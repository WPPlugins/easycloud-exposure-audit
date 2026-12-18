<?php
/**
 * Detects exposures by self-request and filesystem inspection. It never
 * changes or deletes a file: stray files are reported for an administrator to
 * remove, and for exposures only a server rule can fix it emits the exact
 * nginx/Apache snippet.
 *
 * Honesty rule: when a self-request fails, the finding is "unknown", never
 * "ok". A scanner that can't see must not report a clean bill of health.
 * A 403 from a CDN or firewall would read as "blocked", so every self-request
 * is gated on a control file that must be public (see loopback_status()).
 */

defined( 'ABSPATH' ) || exit;

class EasyCloud_EA_Scanner {

	/** Core file that is public on every WordPress 5.6+ site, relative to wp-includes. */
	const CONTROL_FILE = 'js/jquery/jquery.min.js';

	/**
	 * Status codes that prove the server refused to serve the file. A redirect
	 * is not one of them: the file may be public at the address it points to
	 * (an offload bucket, a CDN copy), so an unfollowed 30x is "unknown".
	 */
	const BLOCKED_CODES = array( 401, 403, 404, 410 );

	/** @var int|null Control probe status code; null until first self-request. */
	private $control_code = null;

	/** @var string URL the last HEAD request ended on, after same-path redirects. */
	private $last_url = '';

	/** @var string Target of a redirect the scan refused to follow since the last finding, or ''. */
	private $redirected_to = '';

	/** @var bool True when a probe since the last finding kept redirecting to its own address. */
	private $redirect_loop = false;

	/** @var string Host of an address the scan refused to request since the last finding, because it is not this site's, or ''. */
	private $other_host = '';

	/** @var bool True when a probe since the last finding was answered with a Cloudflare challenge. */
	private $challenged = false;

	/** @var bool True when the control file was answered with a Cloudflare challenge. */
	private $control_challenged = false;

	/** Backup-plugin folders that sit in the content folder. */
	const BACKUP_DIRS = array(
		'updraft',           // UpdraftPlus
		'backups-dup-pro',   // Duplicator Pro
		'backups-dup-lite',  // Duplicator Lite
		'ai1wm-backups',     // All-in-One WP Migration
	);

	/** Backup-plugin folders that sit in the uploads folder. Globs allowed. */
	const UPLOADS_BACKUP_DIRS = array(
		'backwpup/*/backups', // BackWPup 5
		'backwpup-*-backups', // BackWPup 4 and older
	);

	/** Files backup plugins drop in their folders that leak nothing. */
	const HARMLESS_FILES = array( '.htaccess', 'index.html', 'index.php', 'web.config', '.donotbackup' );

	/** Backup archive extensions, tested first in a backup folder. */
	const ARCHIVE_EXTENSIONS = array( 'zip', 'gz', 'tgz', 'tar', 'sql', 'wpress', 'daf', 'bak', '7z', 'rar' );

	/** Most files requested in one backup folder (one per extension), so the scan's requests stay bounded. */
	const PROBES_PER_DIR = 5;

	/** Folder levels searched below a backup folder. */
	const PROBE_DEPTH = 2;

	/** Stray sensitive files to report when found in the WordPress root. */
	const STRAY_FILES = array(
		'wp-config.php.bak',
		'wp-config.php.save',
		'wp-config.php~',
		'wp-config.php.orig',
		'wp-config.txt',
		'.wp-config.php.swp',
	);

	/**
	 * Run all checks. Each finding has:
	 * id, label, status (ok|warn|fail|unknown), detail, fix (none|manual|server_rule).
	 * "manual" means an administrator has to remove the file by hand.
	 */
	public function scan() {
		$findings   = array();
		$findings[] = $this->check_backup_dirs();
		$findings[] = $this->check_php_in_uploads();
		$findings   = array_merge( $findings, $this->check_stray_files() );
		$findings[] = $this->check_directory_listing();
		$findings[] = $this->check_readme();
		$findings[] = $this->check_git();
		return array_values( array_filter( $findings ) );
	}

	// --- individual checks ---------------------------------------------------

	/**
	 * A backup folder is exposed when a real file inside it downloads over
	 * HTTP. Probing the folder URL itself proves nothing: plugins drop a blank
	 * index.html there, which returns 200 while the archives may be blocked,
	 * or 403 while archives are served by name.
	 */
	private function check_backup_dirs() {
		$label   = __( 'Backup directories', 'easycloud-exposure-audit' );
		$exposed    = array();
		$unknown    = array();
		$unserved   = array();
		$unreadable = array();
		$partial    = array();
		foreach ( $this->backup_dirs() as $dir ) {
			$probe = $this->probe_files( $dir['path'] );
			if ( false === $probe ) {
				$unreadable[] = $dir['name']; // PHP cannot list it, so its files cannot be tested
				continue;
			}
			if ( ! $probe['files'] && ! $probe['more'] ) {
				continue; // empty folder: nothing to leak right now
			}
			if ( '' === $dir['url'] ) {
				$unserved[] = $dir['name']; // no address on this site to request it at
				continue;
			}
			// Name the folder by its web path, which is what a visitor would request.
			$name   = ltrim( (string) wp_parse_url( $dir['url'], PHP_URL_PATH ), '/' );
			$served = false;
			$failed = false;
			foreach ( $probe['files'] as $rel ) {
				$code = $this->self_head( $dir['url'] . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) ) );
				if ( 200 === $code ) {
					$served = true;
					break;
				}
				if ( 0 === $code ) {
					$failed = true; // the requests are not answering, so stop: each can take 8 seconds
					break;
				}
			}
			if ( $served ) {
				$exposed[] = $name;
			} elseif ( $failed ) {
				$unknown[] = $name;
			} elseif ( $probe['more'] ) {
				$partial[] = $name; // none of the tested files downloads, but not every kind was tested
			}
		}
		if ( $exposed ) {
			return $this->finding(
				'backup_dirs',
				$label,
				'fail',
				/* translators: %s: comma-separated list of folders */
				sprintf( __( 'Files in these folders download over the web: %s. Anyone who learns an archive name gets a full copy of the site. Block them at the server.', 'easycloud-exposure-audit' ), implode( ', ', $exposed ) ),
				'server_rule'
			);
		}
		if ( $unknown ) {
			return $this->unknown( 'backup_dirs', $label );
		}
		if ( $unreadable ) {
			return $this->unknown(
				'backup_dirs',
				$label,
				/* translators: %s: comma-separated list of folders */
				sprintf( __( 'Could not check %s: PHP cannot read the folder, so the scan cannot pick a file in it to test.', 'easycloud-exposure-audit' ), implode( ', ', $unreadable ) )
			);
		}
		if ( $partial ) {
			return $this->unknown(
				'backup_dirs',
				$label,
				/* translators: 1: comma-separated list of folders, 2: number of files, 3: number of folder levels */
				sprintf( __( 'Could not fully check %1$s: the scan tests up to %2$d kinds of file per folder, %3$d folder levels deep, and these folders hold more. None of the files tested downloads. Check by hand whether the others do, or deploy the server rule below.', 'easycloud-exposure-audit' ), implode( ', ', $partial ), self::PROBES_PER_DIR, self::PROBE_DEPTH ),
				'server_rule'
			);
		}
		if ( $unserved ) {
			return $this->unknown(
				'backup_dirs',
				$label,
				/* translators: %s: comma-separated list of folders */
				sprintf( __( 'Could not check %s: the uploads folder has no address on this site, so the scan cannot request it. Check where it is served whether the backup files download.', 'easycloud-exposure-audit' ), implode( ', ', $unserved ) )
			);
		}
		return $this->finding( 'backup_dirs', $label, 'ok', __( 'No backup files are downloadable over the web.', 'easycloud-exposure-audit' ) );
	}

	/** Extensions a web server may run as PHP. */
	const PHP_EXTENSIONS = array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht', 'phtml', 'phar' );
	/** Most PHP-like and server config files the uploads check reads. */
	const UPLOADS_MAX_PHP = 5000;
	/** Bytes read from each file. A larger file is never called harmless. */
	const READ_BYTES = 1048576;
	/** Files larger than this are matched as text, not tokenized: tokenizing 1 MB can take 200 MB of memory. */
	const TOKENIZE_BYTES = 262144;
	/** Seconds the uploads check may take; the screen waits for it. */
	const UPLOADS_MAX_SECONDS = 10;

	/** Functions whose call, in an uploads file, marks it suspicious. Same list as Fleet Report 1.1.3. */
	const DANGEROUS_CALLS = array(
		'eval', 'assert', 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec',
		'create_function', 'call_user_func', 'call_user_func_array', 'base64_decode', 'gzinflate',
		'gzuncompress', 'gzdecode', 'str_rot13', 'move_uploaded_file', 'file_put_contents', 'fwrite',
		'getallheaders', 'apache_request_headers', 'filter_input',
	);

	/** Request input that a file in uploads has no business reading. */
	const SUPERGLOBALS = array( '$_post', '$_get', '$_request', '$_cookie', '$_files', '$_server', '$_env', '$globals' );

	/**
	 * Files plugins write into uploads that only send a 404, matched byte for
	 * byte (CRLF allowed) so nothing can hide in one. WPForms 1.8.7+
	 * (wpforms_create_index_php_file) puts this in its cache folders.
	 */
	const KNOWN_STUBS = array(
		"<?php\nheader( \$_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );\n",
	);

	/** Most directory entries (files and folders) the uploads check walks. */
	const UPLOADS_MAX_ENTRIES = 200000;

	/**
	 * True only for a file whose first statement halts and runs nothing:
	 * `<?php die;`, `<?php exit();`, `<?php exit(0); ?>`, `<?php die('msg');`.
	 * The argument may only be a whole number, a single-quoted string, or a
	 * double-quoted string with no variable in it. A function whose name merely
	 * starts with die or exit, or an argument that runs code, is not a guard.
	 *
	 * The quantifiers are possessive so a file padded with whitespace cannot make
	 * the match slow. The statement must end in `;` or `?>` inside the part of
	 * the file that was read: a file cut off mid-statement is not a guard.
	 * Same pattern as Sentinel 1.0.4's collector; each plugin keeps its own copy.
	 *
	 * @param string $head Start of the file.
	 * @return bool
	 */
	public static function is_halt_guard( $head ) {
		return 1 === preg_match( '/^[ \t\r\n]*+<\?php[ \t\r\n]++(?:die|exit)[ \t\r\n]*+(?:\([ \t\r\n]*+(?:\'(?:[^\'\\\\]|\\\\.)*+\'|"(?:[^"\\\\$]|\\\\.)*+"|[+-]?[0-9]++)?+[ \t\r\n]*+\))?+[ \t\r\n]*+(?:;|\?>)/is', (string) $head );
	}

	private function check_php_in_uploads() {
		$label = __( 'PHP in uploads', 'easycloud-exposure-audit' );
		$base  = $this->uploads()['path'];
		if ( '' === $base ) {
			return $this->unknown( 'php_uploads', $label, __( 'The uploads folder could not be located.', 'easycloud-exposure-audit' ) );
		}
		$started   = microtime( true );
		$hits      = array();
		$code      = array();
		$n         = 0; // PHP-like and config files read
		$walked    = 0; // all entries visited
		$truncated = false;
		// A folder that can be listed but not entered (no execute permission) yields
		// names the walk cannot stat: every file would be skipped and read as clean.
		if ( is_dir( $base ) && ! self::can_enter( is_readable( $base ), is_executable( $base ) ) ) {
			return $this->unknown( 'php_uploads', $label, __( 'The uploads folder could not be read.', 'easycloud-exposure-audit' ) );
		}
		if ( is_dir( $base ) ) {
			try {
				// SELF_FIRST shows each folder before its contents. A folder that cannot
				// be opened, whatever the reason, is skipped instead of ending the walk,
				// and the iterator remembers that it skipped one (as in Sentinel 1.0.4).
				$it = new class( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST ) extends RecursiveIteratorIterator {
					/** @var bool */
					public $skipped = false;

					#[\ReturnTypeWillChange]
					public function callGetChildren() {
						try {
							return parent::callGetChildren();
						} catch ( \Exception $e ) {
							$this->skipped = true;
							return new RecursiveArrayIterator( array() );
						}
					}
				};
				foreach ( $it as $f ) {
					// Bound the walk on huge media libraries, but count only PHP
					// candidates against the read cap: images must not use it up.
					if ( ++$walked > self::UPLOADS_MAX_ENTRIES ) {
						$truncated = true;
						break;
					}
					if ( $f->isDir() ) {
						// A folder needs both permissions: read to list it, execute to reach its files.
						// A linked folder is not followed (it may lead anywhere), yet a web server
						// may serve what is in it: either way its contents go unchecked.
						if ( $f->isLink() || ! self::can_enter( $f->isReadable(), $f->isExecutable() ) ) {
							$truncated = true;
						}
						continue;
					}
					$kind = $f->isFile() ? self::file_kind( $f->getFilename() ) : '';
					if ( '' === $kind ) {
						continue;
					}
					if ( ++$n > self::UPLOADS_MAX_PHP ) {
						$truncated = true;
						break;
					}
					if ( ! $f->isReadable() ) {
						$truncated = true; // a PHP file we cannot read is unchecked
						continue;
					}
					$head = file_get_contents( $f->getPathname(), false, null, 0, self::READ_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, first 1 MB only.
					if ( false === $head ) {
						$truncated = true;
						continue;
					}
					if ( 'config' === $kind ) {
						$class = self::enables_php( $head ) ? 'suspicious' : '';
						if ( '' === $class && strlen( $head ) >= self::READ_BYTES ) {
							$truncated = true; // the rest of a config file this long went unread
						}
					} else {
						$class = self::classify( $head, strlen( $head ) < self::READ_BYTES );
					}
					$rel = str_replace( wp_normalize_path( $base ), 'uploads', wp_normalize_path( $f->getPathname() ) );
					if ( 'suspicious' === $class ) {
						$hits[] = $rel;
					} elseif ( 'code' === $class ) {
						$code[] = $rel;
					}
					// Reading files is the slow part, so look at the clock after each one.
					if ( microtime( true ) - $started >= self::UPLOADS_MAX_SECONDS ) {
						$truncated = true;
						break;
					}
				}
				if ( $it->skipped ) {
					$truncated = true;
				}
			} catch ( \Exception $e ) {
				return $this->unknown( 'php_uploads', $label, __( 'The uploads folder could not be read.', 'easycloud-exposure-audit' ) );
			}
		}
		if ( $hits ) {
			return $this->finding(
				'php_uploads',
				$label,
				'fail',
				/* translators: %s: comma-separated list of file paths */
				sprintf( __( 'Files in uploads that run dangerous code, or server config there that makes PHP run: %s. Investigate them as possible webshells.', 'easycloud-exposure-audit' ), implode( ', ', array_slice( $hits, 0, 10 ) ) ),
				'server_rule'
			);
		}
		if ( $truncated ) {
			$detail = __( 'The uploads folder is too large or too slow to scan in time, or has linked folders, or folders or files the scan cannot read, so it was not fully scanned. No suspicious PHP was found in the part that was checked.', 'easycloud-exposure-audit' );
			if ( $code ) {
				/* translators: %s: comma-separated list of file paths */
				$detail .= ' ' . sprintf( __( 'PHP files that run code were found: %s. Uploads should hold no PHP.', 'easycloud-exposure-audit' ), implode( ', ', array_slice( $code, 0, 10 ) ) );
			}
			return $this->unknown( 'php_uploads', $label, $detail, $code ? 'server_rule' : 'none' );
		}
		if ( $code ) {
			return $this->finding(
				'php_uploads',
				$label,
				'warn',
				/* translators: %s: comma-separated list of file paths */
				sprintf( __( 'PHP files that run code are in uploads: %s. Uploads should hold no PHP. Check what put them there.', 'easycloud-exposure-audit' ), implode( ', ', array_slice( $code, 0, 10 ) ) ),
				'server_rule'
			);
		}
		return $this->finding( 'php_uploads', $label, 'ok', __( 'No PHP that runs code in the uploads folder.', 'easycloud-exposure-audit' ) );
	}

	/**
	 * What a file in uploads is to the scan: "php" when any dotted part of its
	 * name after the first is a PHP extension (x.php, x.php.jpg, which some
	 * Apache setups run), "config" for .htaccess, .user.ini and php.ini (which
	 * PHP-CGI reads from the script's folder), else "". Same as Fleet Report 1.1.3.
	 *
	 * @param string $name File name.
	 * @return string
	 */
	private static function file_kind( $name ) {
		$name = strtolower( (string) $name );
		if ( in_array( $name, array( '.htaccess', '.user.ini', 'php.ini' ), true ) ) {
			return 'config';
		}
		$parts = explode( '.', $name );
		array_shift( $parts );
		return array_intersect( $parts, self::PHP_EXTENSIONS ) ? 'php' : '';
	}

	/**
	 * Whether server config text can make PHP run from uploads: a handler or
	 * type whose value names PHP, FastCGI or a proxy (ForceType, SetHandler,
	 * AddHandler, AddType, anywhere on a line), a prepended or appended file,
	 * short tags, or the engine switched on. A handler of another kind, such as
	 * a security plugin's "AddHandler cgi-script .php", or "engine off", is not.
	 */
	private static function enables_php( $text ) {
		return 1 === preg_match( '/\b(?:AddHandler|SetHandler|AddType|ForceType)\s+["\']?[^\s"\']*(?:php|fcgi|proxy:)|auto_(?:prepend|append)_file|short_open_tag\s*=?\s*["\']?(?:1|on|true|yes)\b|\bengine\s*=?\s*(?:1|on|true|yes)\b/i', (string) $text );
	}

	/**
	 * Classifies the start of a PHP-like file: "guard" (a halt guard or a
	 * KNOWN_STUBS file), "inert" (only tags, comments and HTML), "suspicious"
	 * (a dangerous call or request input) or "code" (anything else that runs).
	 * A file not read whole is never inert. A file over TOKENIZE_BYTES is
	 * matched as text, to bound memory. Same as Fleet Report 1.1.5; each plugin
	 * keeps its own copy (ADR 0001).
	 *
	 * @param string $content  Start of the file.
	 * @param bool   $complete Whether $content is the whole file.
	 * @return string
	 */
	private static function classify( $content, $complete ) {
		if ( self::is_halt_guard( $content ) || in_array( str_replace( "\r\n", "\n", $content ), self::KNOWN_STUBS, true ) ) {
			return 'guard';
		}
		if ( ! function_exists( 'token_get_all' ) || strlen( $content ) > self::TOKENIZE_BYTES ) {
			return self::classify_text( $content, $complete );
		}
		$tokens = token_get_all( $content );
		$skip   = array( T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT );
		$runs   = false;
		foreach ( $tokens as $i => $t ) {
			if ( ! is_array( $t ) ) {
				// A backtick runs a shell command; a lone $ starts a variable variable.
				if ( '`' === $t || '$' === $t ) {
					return 'suspicious';
				}
				$runs = true;
				continue;
			}
			if ( in_array( $t[0], $skip, true ) ) {
				continue;
			}
			if ( T_INLINE_HTML === $t[0] ) {
				// "<?" read as HTML still runs where short tags are on: judge the text instead.
				if ( false !== strpos( $t[1], '<?' ) ) {
					return self::classify_text( $content, $complete );
				}
				continue;
			}
			$runs = true;
			$text = strtolower( $t[1] );
			// The last part of a name, so \system and (PHP 8) namespace\system read as system.
			$name = substr( (string) strrchr( '\\' . $text, '\\' ), 1 );
			$j    = self::next_index( $tokens, $i );
			$next = $j < 0 ? null : $tokens[ $j ];
			switch ( $t[0] ) {
				case T_EVAL:
					return 'suspicious';
				case T_INCLUDE:
				case T_INCLUDE_ONCE:
				case T_REQUIRE:
				case T_REQUIRE_ONCE:
					// include $x; or include( $x );
					if ( '(' === $next ) {
						$j    = self::next_index( $tokens, $j );
						$next = $j < 0 ? null : $tokens[ $j ];
					}
					if ( is_array( $next ) && T_VARIABLE === $next[0] ) {
						return 'suspicious';
					}
					break;
				case T_VARIABLE:
					if ( '(' === $next || in_array( $text, self::SUPERGLOBALS, true ) ) {
						return 'suspicious';
					}
					break;
				case T_CONSTANT_ENCAPSED_STRING:
				case T_ENCAPSED_AND_WHITESPACE:
					if ( false !== strpos( $text, 'php://input' ) ) {
						return 'suspicious';
					}
					break;
				default:
					if ( '(' === $next && in_array( $name, self::DANGEROUS_CALLS, true ) ) {
						return 'suspicious';
					}
			}
		}
		return ( $runs || ! $complete ) ? 'code' : 'inert';
	}

	/**
	 * Text-only stand-in for classify(), used without the tokenizer or when
	 * short tags may apply. Comments are not stripped, so a match in a comment
	 * reads as suspicious: a false alarm, never a false "clean".
	 */
	private static function classify_text( $content, $complete ) {
		$calls = implode( '|', self::DANGEROUS_CALLS );
		if ( preg_match( '/\b(?:' . $calls . ')\s*\(|`|\$\s*[{$]|\$\w+\s*\(|\$_(?:POST|GET|REQUEST|COOKIE|FILES|SERVER|ENV)\b|\$GLOBALS\b|php:\/\/input|\b(?:include|require)(?:_once)?[\s(]*\$/i', $content ) ) {
			return 'suspicious';
		}
		return ( false !== strpos( $content, '<?' ) || ! $complete ) ? 'code' : 'inert';
	}

	/** Index of the next token after $i that is not whitespace or a comment, or -1. */
	private static function next_index( array $tokens, $i ) {
		$count = count( $tokens );
		for ( $j = $i + 1; $j < $count; $j++ ) {
			if ( ! is_array( $tokens[ $j ] ) || ! in_array( $tokens[ $j ][0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				return $j;
			}
		}
		return -1;
	}

	private function check_stray_files() {
		$out = array();
		foreach ( self::STRAY_FILES as $name ) {
			if ( is_file( $this->core_dir() . $name ) ) {
				$out[] = $this->finding(
					'stray_' . md5( $name ),
					__( 'Stray sensitive file', 'easycloud-exposure-audit' ),
					'fail',
					/* translators: %s: file name */
					sprintf( __( '%s is in the WordPress root and may leak database credentials. Delete it over SFTP or with your host\'s file manager.', 'easycloud-exposure-audit' ), $name ),
					'manual'
				);
			}
		}
		if ( is_file( $this->content_dir() . '/debug.log' ) ) {
			$label = __( 'Exposed debug.log', 'easycloud-exposure-audit' );
			$code  = $this->self_head( content_url( '/debug.log' ) );
			if ( 200 === $code ) {
				$out[] = $this->finding( 'debug_log', $label, 'fail', __( 'The debug.log in your content folder downloads over the web and can leak paths and data. Delete it over SFTP or with your host\'s file manager, and turn off WP_DEBUG_LOG if you no longer need it.', 'easycloud-exposure-audit' ), 'manual' );
			} elseif ( 0 === $code ) {
				$out[] = $this->unknown( 'debug_log', $label );
			}
		}
		return $out;
	}

	private function check_directory_listing() {
		$label = __( 'Directory listing', 'easycloud-exposure-audit' );
		$url   = $this->uploads()['url'];
		if ( '' === $url ) {
			return $this->unknown( 'dir_listing', $label, __( 'Could not check: the uploads folder has no address on this site, so the scan cannot request it.', 'easycloud-exposure-audit' ) );
		}
		$code = $this->self_head( trailingslashit( $url ) );
		if ( 0 === $code ) {
			return $this->unknown( 'dir_listing', $label );
		}
		$body = 200 === $code ? $this->self_get_snippet() : '';
		if ( null === $body ) {
			return $this->unknown( 'dir_listing', $label );
		}
		if ( false !== stripos( $body, 'Index of' ) ) {
			return $this->finding( 'dir_listing', $label, 'fail', __( 'The uploads folder returns a file listing. Turn off directory indexes at the server.', 'easycloud-exposure-audit' ), 'server_rule' );
		}
		return $this->finding( 'dir_listing', $label, 'ok', __( 'Directory listing is not exposed.', 'easycloud-exposure-audit' ) );
	}

	private function check_readme() {
		$label = __( 'readme.html', 'easycloud-exposure-audit' );
		if ( ! is_file( $this->core_dir() . 'readme.html' ) ) {
			return $this->finding( 'readme', $label, 'ok', __( 'readme.html is not present.', 'easycloud-exposure-audit' ) );
		}
		$code = $this->self_head( site_url( '/readme.html' ) );
		if ( 0 === $code ) {
			return $this->unknown( 'readme', $label );
		}
		if ( 200 === $code ) {
			return $this->finding( 'readme', $label, 'warn', __( 'readme.html in the WordPress root is public and reveals the WordPress version. Delete it over SFTP or with your host\'s file manager. WordPress restores it on core updates.', 'easycloud-exposure-audit' ), 'manual' );
		}
		return $this->finding( 'readme', $label, 'ok', __( 'readme.html is blocked from the web.', 'easycloud-exposure-audit' ) );
	}

	private function check_git() {
		$label = __( '.git exposure', 'easycloud-exposure-audit' );
		if ( ! is_dir( $this->core_dir() . '.git' ) ) {
			return $this->finding( 'git', $label, 'ok', __( 'No .git folder in the WordPress root.', 'easycloud-exposure-audit' ) );
		}
		$code = $this->self_head( site_url( '/.git/config' ) );
		if ( 0 === $code ) {
			return $this->unknown( 'git', $label );
		}
		if ( 200 === $code ) {
			return $this->finding( 'git', $label, 'fail', __( 'The .git folder downloads over the web, leaking full source and history. Block it at the server.', 'easycloud-exposure-audit' ), 'server_rule' );
		}
		return $this->finding( 'git', $label, 'ok', __( 'The .git folder is blocked from the web.', 'easycloud-exposure-audit' ) );
	}

	// --- server rule ---------------------------------------------------------

	/**
	 * The server rule that blocks static exposures, for the detected server.
	 * Paths are derived from this site's real URLs, so subfolder installs and
	 * renamed wp-content folders get correct rules.
	 *
	 * @return array{server:string,code:string}
	 */
	public function server_snippet() {
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) ) : '';
		$content  = $this->url_path( content_url() );
		$backups  = '(?:' . implode( '|', array_map( array( $this, 'glob_to_regex' ), self::BACKUP_DIRS ) ) . ')';
		// BackWPup keeps its archives in the uploads folder, which can live outside
		// the content folder. On multisite the network's uploads folder holds every
		// site's files, so the rules are written for it.
		$uploads_url     = $this->uploads( true )['url'];
		$uploads         = '' !== $uploads_url ? $this->url_path( $uploads_url ) : '';
		$uploads_backups = '(?:' . implode( '|', array_map( array( $this, 'glob_to_regex' ), self::UPLOADS_BACKUP_DIRS ) ) . ')';
		// With no path of its own (served from another address, or from the site
		// root) an uploads rule would match the whole site, so none is written.
		$has_uploads = '' !== $uploads;

		if ( false !== strpos( $software, 'apache' ) || false !== strpos( $software, 'litespeed' ) ) {
			return array(
				'server' => 'Apache',
				'code'   => "# 1) Add to the .htaccess in the WordPress root, above the WordPress block.\n"
					. 'RedirectMatch 403 (?i)^' . $content . '/' . $backups . "/\n"
					. ( $has_uploads ? 'RedirectMatch 403 (?i)^' . $uploads . '/' . $uploads_backups . "/\n" : '' )
					. 'RedirectMatch 403 (?i)^' . $content . "/backup[-_]\n"
					. "# Dotfiles (.git, .env and the rest), except /.well-known/, which certificate renewals use.\n"
					. "RedirectMatch 403 (?i)/\\.(?!well-known/)\n"
					. "<FilesMatch \"(?i)(?:\\.(?:bak|save|orig|old|swp|swo|sql|sql\\.gz|log)|~)$\">\n"
					. "  Require all denied\n"
					. "</FilesMatch>\n"
					. "# If the site returns a 500 error after this, your host doesn't allow the next line. Remove it.\n"
					. "Options -Indexes\n\n"
					. "# 2) Create .htaccess inside the uploads folder with:\n"
					. "<FilesMatch \"(?i)\\.(php[0-9]?|pht|phtml|phar)$\">\n"
					. "  Require all denied\n"
					. '</FilesMatch>',
			);
		}

		return array(
			'server' => 'nginx',
			'code'   => "# Add inside the site's server block, ABOVE every other regex location: the one that passes\n"
				. "# .php to PHP-FPM, and any static-file or caching one (it would serve a .gz or .jpg first).\n"
				. "# nginx uses the first regex location that matches, so order matters.\n"
				. 'location ~* ^' . $content . '/' . $backups . "/ { deny all; }\n"
				. ( $has_uploads ? 'location ~* ^' . $uploads . '/' . $uploads_backups . "/ { deny all; }\n" : '' )
				. 'location ~* ^' . $content . "/backup[-_] { deny all; }\n"
				. "# Dotfiles (.git, .env and the rest), except /.well-known/, which certificate renewals use.\n"
				. "location ~ /\\.(?!well-known/) { deny all; }\n"
				. "location ~* (?:\\.(?:bak|save|orig|old|swp|swo|sql|sql\\.gz|log)|~)$ { deny all; }\n"
				. ( $has_uploads
					? "# Never execute PHP from uploads (webshell containment).\n"
						. 'location ~* ^' . $uploads . "/.*\\.(?:php[0-9]?|pht|phtml|phar)(?:$|/) { deny all; }\n"
					: "# The uploads folder has no path of its own on this site, so no uploads rule is written. Block PHP where it is served.\n" )
				. 'autoindex off;',
		);
	}

	// --- helpers -------------------------------------------------------------

	/**
	 * Backup folders that exist on this site, each with the URL it is served at.
	 * url is '' when the folder has no address on this site; name is then shown.
	 *
	 * @return array<int,array{path:string,url:string,name:string}>
	 */
	private function backup_dirs() {
		$out = array();
		foreach ( self::BACKUP_DIRS as $name ) {
			$path = $this->content_dir() . '/' . $name;
			if ( is_dir( $path ) ) {
				$out[] = array( 'path' => $path, 'url' => content_url( $name ), 'name' => $name );
			}
		}
		// This site's uploads folder and, on multisite, the network's: BackWPup
		// runs network-wide and writes to the main site's folder.
		$seen = array();
		foreach ( array( $this->uploads(), $this->uploads( true ) ) as $uploads ) {
			if ( '' === $uploads['path'] || isset( $seen[ $uploads['path'] ] ) ) {
				continue;
			}
			$seen[ $uploads['path'] ] = true;
			foreach ( self::UPLOADS_BACKUP_DIRS as $pattern ) {
				// glob() returns false, not an empty array, when it cannot read the folder.
				$matches = glob( $uploads['path'] . '/' . $pattern, GLOB_ONLYDIR );
				foreach ( is_array( $matches ) ? $matches : array() as $path ) {
					if ( ! is_string( $path ) || ! is_dir( $path ) ) {
						continue;
					}
					$rel   = ltrim( substr( wp_normalize_path( $path ), strlen( $uploads['path'] ) ), '/' );
					$out[] = array(
						'path' => $path,
						'url'  => '' !== $uploads['url'] ? $uploads['url'] . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) ) : '',
						'name' => 'uploads/' . $rel,
					);
				}
			}
		}
		return $out;
	}

	/**
	 * An uploads folder as WordPress resolves it, wherever it lives, with the
	 * address this site's own web server serves it at.
	 *
	 * @param bool $network On multisite, the main site's folder instead of the current site's.
	 * @return array{path:string,url:string} without trailing slashes. path is '' when unknown;
	 *                                       url is '' when the folder has no address on this site.
	 */
	private function uploads( $network = false ) {
		$switched = $network && is_multisite() && ! is_main_site();
		if ( $switched ) {
			switch_to_blog( get_main_site_id() );
		}
		$dir = wp_get_upload_dir();
		if ( $switched ) {
			restore_current_blog();
		}
		$path = isset( $dir['basedir'] ) ? untrailingslashit( wp_normalize_path( (string) $dir['basedir'] ) ) : '';
		$url  = isset( $dir['baseurl'] ) ? untrailingslashit( (string) $dir['baseurl'] ) : '';
		return array(
			'path' => $path,
			'url'  => $this->own_url( $path, $url ),
		);
	}

	/**
	 * The address on this site for a folder WordPress says is served at $url.
	 * A CDN or offload plugin can point that URL at another host; the files on
	 * this server are then still reachable at the folder's own path, and the
	 * scan must not send its requests to the other host.
	 *
	 * @param string $path Absolute folder path, normalized, no trailing slash.
	 * @param string $url  URL WordPress reports for it, no trailing slash.
	 * @return string URL on this site, or '' when there is none.
	 */
	private function own_url( $path, $url ) {
		if ( $this->is_own_host( (string) wp_parse_url( $url, PHP_URL_HOST ) ) ) {
			return $url;
		}
		if ( '' === $path ) {
			return '';
		}
		$core = untrailingslashit( wp_normalize_path( $this->core_dir() ) );
		if ( 0 === strpos( $path . '/', $core . '/' ) ) {
			return untrailingslashit( site_url( substr( $path, strlen( $core ) ) ) );
		}
		$content = wp_normalize_path( $this->content_dir() );
		if ( 0 === strpos( $path . '/', $content . '/' ) ) {
			return untrailingslashit( content_url( substr( $path, strlen( $content ) ) ) );
		}
		return '';
	}

	/**
	 * The content folder. UpdraftPlus, Duplicator and All-in-One WP Migration keep
	 * their backups under it, and WordPress writes debug.log to it by default.
	 * WordPress has no function that returns this path.
	 */
	private function content_dir() {
		return untrailingslashit( WP_CONTENT_DIR );
	}

	/** The folder WordPress core is installed in, with a trailing slash. It is served at site_url(). */
	private function core_dir() {
		return trailingslashit( ABSPATH );
	}

	/**
	 * Files in a backup folder to request, searching PROBE_DEPTH folder levels
	 * down: one per extension, archive extensions first, PROBES_PER_DIR at most.
	 * A server rule usually blocks by extension, so one file of each kind
	 * stands for the rest. "more" is true when something went untested: a
	 * deeper or unreadable or linked folder, or more kinds of file than fit.
	 *
	 * @param string $dir Absolute folder path.
	 * @return array{files:string[],more:bool}|false Paths relative to $dir; false when $dir cannot be read.
	 */
	private function probe_files( $dir ) {
		$by_ext = array();
		$more   = false;
		$queue  = array( array( '', 0 ) );
		while ( $queue ) {
			list( $rel, $depth ) = array_shift( $queue );
			$names = scandir( '' === $rel ? $dir : $dir . '/' . $rel );
			if ( false === $names ) {
				if ( '' === $rel ) {
					return false;
				}
				$more = true;
				continue;
			}
			foreach ( $names as $name ) {
				if ( '.' === $name || '..' === $name || in_array( strtolower( $name ), self::HARMLESS_FILES, true ) ) {
					continue;
				}
				$sub  = '' === $rel ? $name : $rel . '/' . $name;
				$path = $dir . '/' . $sub;
				if ( is_dir( $path ) ) {
					// A linked folder is not followed: it may lead anywhere.
					if ( $depth < self::PROBE_DEPTH && ! is_link( $path ) ) {
						$queue[] = array( $sub, $depth + 1 );
					} else {
						$more = true;
					}
				} elseif ( is_file( $path ) ) {
					$ext = strtolower( (string) pathinfo( $name, PATHINFO_EXTENSION ) );
					if ( ! isset( $by_ext[ $ext ] ) ) {
						$by_ext[ $ext ] = $sub;
					}
				} else {
					$more = true; // listed but not reachable (a folder PHP can read but not enter)
				}
			}
		}
		// Archive extensions first, in the order listed, then the rest.
		$order = array_merge( array_intersect( self::ARCHIVE_EXTENSIONS, array_keys( $by_ext ) ), array_diff( array_keys( $by_ext ), self::ARCHIVE_EXTENSIONS ) );
		$files = array();
		foreach ( $order as $ext ) {
			$files[] = $by_ext[ $ext ];
		}
		return array(
			'files' => array_slice( $files, 0, self::PROBES_PER_DIR ),
			'more'  => $more || count( $files ) > self::PROBES_PER_DIR,
		);
	}

	/** URL path without trailing slash, regex-quoted, e.g. "/wp-content". */
	private function url_path( $url ) {
		return preg_quote( untrailingslashit( (string) wp_parse_url( $url, PHP_URL_PATH ) ), '#' );
	}

	private function glob_to_regex( $glob ) {
		return str_replace( '\*', '[^/]+', preg_quote( $glob, '#' ) );
	}

	/**
	 * HEAD a URL on this site and return the status code, or 0 when the answer
	 * says nothing about exposure. Redirects are followed only when they keep
	 * the same host and path (http to https, adding or dropping www), so a
	 * forced-HTTPS site isn't misread. Any other redirect is unknown: the scan
	 * will not chase it to another host, and cannot call the file blocked.
	 */
	private function self_head( $url ) {
		// A CDN plugin can filter content_url() onto another host. Its answer says
		// nothing about this server, and the scan only requests this site's own addresses.
		$host = (string) wp_parse_url( $url, PHP_URL_HOST );
		if ( ! $this->is_own_host( $host ) ) {
			$this->other_host = $host;
			return 0;
		}
		if ( 200 !== $this->loopback_status() ) {
			return 0;
		}
		$code = $this->head_code( $url );
		// 429, 5xx, unfollowed redirects and the like say nothing about exposure: report them as unknown.
		return ( 200 === $code || in_array( $code, self::BLOCKED_CODES, true ) ) ? $code : 0;
	}

	/**
	 * Status code of the control file, fetched once per scan. Anything but 200
	 * means something other than the web server is answering self-requests
	 * (a CDN bot filter, a WAF, a login wall), so no result can be trusted.
	 */
	private function loopback_status() {
		if ( null === $this->control_code ) {
			// site_url(), not includes_url(): CDN plugins filter includes_url() to
			// another host, whose 200 would hide a block on this one. The query string
			// is new each scan, so a CDN cache cannot answer for the web server.
			$url                      = add_query_arg( 'easycloud_ea_scan', wp_generate_password( 12, false ), site_url( WPINC . '/' . self::CONTROL_FILE ) );
			$this->challenged         = false;
			$this->control_code       = $this->head_code( $url );
			$this->control_challenged = $this->challenged;
		}
		return $this->control_code;
	}

	private function head_code( $url ) {
		$origin         = wp_parse_url( $url );
		$host           = isset( $origin['host'] ) ? $origin['host'] : '';
		$path           = isset( $origin['path'] ) ? $origin['path'] : '';
		$this->last_url = $url;
		$code           = 0;
		for ( $hop = 0; $hop < 5; $hop++ ) {
			// Request to this same site; local certificates are often self-signed.
			// The safe variant refuses targets that resolve to internal addresses
			// on any host other than the site's own.
			$resp = wp_safe_remote_head( $url, array( 'timeout' => 8, 'redirection' => 0, 'sslverify' => $this->verify_tls() ) );
			if ( is_wp_error( $resp ) ) {
				return 0;
			}
			$code = (int) wp_remote_retrieve_response_code( $resp );
			// A Cloudflare challenge page says nothing about the file: Cloudflare judged
			// the server's own request, which no visitor makes.
			$mitigated = wp_remote_retrieve_header( $resp, 'cf-mitigated' );
			$mitigated = is_array( $mitigated ) ? implode( ',', $mitigated ) : (string) $mitigated;
			if ( false !== stripos( $mitigated, 'challenge' ) ) {
				$this->challenged = true;
				return 0;
			}
			$location = wp_remote_retrieve_header( $resp, 'location' );
			$location = is_array( $location ) ? (string) reset( $location ) : (string) $location;
			if ( $code < 300 || $code > 399 ) {
				return $code;
			}
			$next = in_array( $code, array( 301, 302, 307, 308 ), true ) ? $this->resolve_redirect( $url, $location ) : '';
			if ( '' === $next || ! $this->same_site_host( $host, (string) wp_parse_url( $next, PHP_URL_HOST ) )
				|| (string) wp_parse_url( $next, PHP_URL_PATH ) !== $path ) {
				$this->redirected_to = '' !== $next ? $next : $location;
				return $code;
			}
			$url            = $next;
			$this->last_url = $url;
		}
		// Still redirecting after five requests (scheme, www and one spare hop need four).
		$this->redirect_loop = true;
		return $code;
	}

	/**
	 * Absolute http(s) URL a Location header points to, or '' when it cannot
	 * be resolved without guessing.
	 *
	 * @param string $from     URL that answered with the redirect.
	 * @param string $location Location header value.
	 * @return string
	 */
	private function resolve_redirect( $from, $location ) {
		$location = trim( $location );
		$p        = wp_parse_url( $from );
		if ( '' === $location || empty( $p['scheme'] ) || empty( $p['host'] ) ) {
			return '';
		}
		if ( 0 === strpos( $location, '//' ) ) {
			return $p['scheme'] . ':' . $location;
		}
		if ( 0 === strpos( $location, '/' ) ) {
			// Relative redirect: keep the scheme, host and port of the request.
			return $p['scheme'] . '://' . $p['host'] . ( isset( $p['port'] ) ? ':' . $p['port'] : '' ) . $location;
		}
		return 1 === preg_match( '#^https?://#i', $location ) ? $location : '';
	}

	/**
	 * Whether a folder's contents can be reached: read permission to list it and
	 * execute permission to reach its files. On Windows PHP answers the execute
	 * test for program files only, never for a folder, so read alone decides there.
	 *
	 * @param bool $readable   Result of the read test.
	 * @param bool $executable Result of the execute test.
	 * @return bool
	 */
	private static function can_enter( $readable, $executable ) {
		return $readable && ( '\\' === DIRECTORY_SEPARATOR || $executable );
	}

	/** True when a host is this site's own, by its WordPress address or its site address. */
	private function is_own_host( $host ) {
		foreach ( array( site_url(), home_url() ) as $own ) {
			if ( $this->same_site_host( $host, (string) wp_parse_url( $own, PHP_URL_HOST ) ) ) {
				return true;
			}
		}
		return false;
	}

	/** True when two hosts are the same site: equal, or differing only by a leading "www.". */
	private function same_site_host( $a, $b ) {
		$a = preg_replace( '/^www\./', '', strtolower( (string) $a ) );
		$b = preg_replace( '/^www\./', '', strtolower( (string) $b ) );
		return '' !== $a && $a === $b;
	}

	/**
	 * Whether to verify the certificate on a request to this same site. Local
	 * certificates are often self-signed, so this follows the filter WordPress
	 * uses for its own loopback requests (off unless a site turns it on).
	 */
	private function verify_tls() {
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core's own filter for loopback requests.
		return (bool) apply_filters( 'https_local_ssl_verify', false );
	}

	/**
	 * First 2 KB of the page the last self_head() reached, or null when the GET
	 * fails or doesn't return 200, so callers can report "unknown".
	 */
	private function self_get_snippet() {
		$resp = wp_safe_remote_get( $this->last_url, array( 'timeout' => 8, 'redirection' => 0, 'sslverify' => $this->verify_tls(), 'limit_response_size' => 2048 ) );
		if ( is_wp_error( $resp ) || 200 !== (int) wp_remote_retrieve_response_code( $resp ) ) {
			return null;
		}
		return (string) wp_remote_retrieve_body( $resp );
	}

	private function unknown( $id, $label, $detail = '', $fix = 'none' ) {
		if ( '' === $detail && ( $this->challenged || $this->control_challenged ) ) {
			$detail = __( 'Could not check: Cloudflare answered the scan with a challenge page. The scan\'s requests come from the server itself, which Cloudflare judges differently from visitors. Let the server\'s own address through, then scan again.', 'easycloud-exposure-audit' );
		} elseif ( '' === $detail && $this->control_code && 200 !== $this->control_code ) {
			$detail = sprintf(
				/* translators: %d: HTTP status code */
				__( 'Could not check: a public WordPress core file returned HTTP %d to the scan, so a CDN, firewall or security plugin is answering instead of the web server. Allow requests from the server to itself, then scan again.', 'easycloud-exposure-audit' ),
				$this->control_code
			);
		} elseif ( '' === $detail && '' !== $this->other_host ) {
			$detail = sprintf(
				/* translators: %s: host name */
				__( 'Could not check: WordPress serves this address from another host (%s), and the scan only requests this site\'s own addresses. Check there whether the file downloads.', 'easycloud-exposure-audit' ),
				sanitize_text_field( substr( $this->other_host, 0, 200 ) )
			);
		} elseif ( '' === $detail && $this->redirect_loop ) {
			$detail = __( 'Could not check: the address kept redirecting to itself, so the scan never got an answer. Open the address in a private browser window to check by hand.', 'easycloud-exposure-audit' );
		} elseif ( '' === $detail && '' !== $this->redirected_to ) {
			$detail = sprintf(
				/* translators: %s: address the request was redirected to */
				__( 'Could not check: the request was redirected to %s, and the scan does not follow redirects to another address. The file may be public there. Open the original address in a private browser window to check by hand.', 'easycloud-exposure-audit' ),
				sanitize_text_field( substr( $this->redirected_to, 0, 200 ) )
			);
		} elseif ( '' === $detail ) {
			$detail = __( 'Could not check: the site\'s request to itself failed or got an unexpected response. Loopback requests may be blocked or rate-limited by the host or a firewall.', 'easycloud-exposure-audit' );
		}
		return $this->finding( $id, $label, 'unknown', $detail, $fix );
	}

	private function finding( $id, $label, $status, $detail, $fix = 'none' ) {
		// Each check ends in one finding, so a refused redirect belongs to this one only.
		$this->redirected_to = '';
		$this->redirect_loop = false;
		$this->other_host    = '';
		$this->challenged    = false;
		return array(
			'id'     => $id,
			'label'  => $label,
			'status' => $status,
			'detail' => $detail,
			'fix'    => $fix,
		);
	}
}
