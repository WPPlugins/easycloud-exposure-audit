<?php
/**
 * Runtime hardening: the protections a PHP plugin can genuinely enforce,
 * because the requests they concern route through WordPress.
 */

defined( 'ABSPATH' ) || exit;

class EasyCloud_EA_Hardener {

	/** @var array */
	private $settings;

	public function __construct( array $settings ) {
		$this->settings = $settings;
	}

	public function hooks() {
		$s = $this->settings;

		if ( ! empty( $s['block_xmlrpc'] ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			// hooks() runs during plugins_loaded, so stop xmlrpc.php right now;
			// a later hook would let it bootstrap the rest of WordPress.
			$this->block_xmlrpc_request();
			// Remove pingback header/method.
			add_filter( 'wp_headers', array( $this, 'strip_pingback_header' ) );
			add_filter( 'xmlrpc_methods', array( $this, 'strip_pingback_method' ) );
		}

		if ( ! empty( $s['block_user_enum'] ) ) {
			// The `request` filter sees the query vars WordPress parsed, so it
			// covers POST and forms like "1,2", and runs long before core's
			// redirect_canonical turns ?author=1 into /author/username/.
			add_filter( 'request', array( $this, 'block_author_enum' ) );
			// oEmbed responses name each post's author and link the author archive.
			add_filter( 'oembed_response_data', array( $this, 'strip_oembed_author' ) );
			// The users sitemap lists every author's archive URL, which carries the username.
			add_filter( 'wp_sitemaps_add_provider', array( $this, 'drop_users_sitemap' ), 10, 2 );
		}

		if ( ! empty( $s['restrict_rest_users'] ) ) {
			add_filter( 'rest_endpoints', array( $this, 'restrict_rest_user_endpoints' ) );
		}

		if ( ! empty( $s['security_headers'] ) ) {
			add_filter( 'wp_headers', array( $this, 'add_security_headers' ) );
			add_action( 'send_headers', array( $this, 'send_security_headers' ) );
		}

		if ( ! empty( $s['hide_version'] ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
		}

		if ( ! empty( $s['disable_file_edit'] ) ) {
			// DISALLOW_FILE_EDIT is normally a constant; enforce equivalently by
			// denying the edit capabilities at runtime.
			add_filter( 'map_meta_cap', array( $this, 'deny_file_edit_caps' ), 10, 2 );
		}

		if ( ! empty( $s['obscure_login_errors'] ) ) {
			add_filter( 'login_errors', array( $this, 'generic_login_error' ) );
		}
	}

	public function block_xmlrpc_request() {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			status_header( 403 );
			exit( 'XML-RPC disabled.' );
		}
	}

	/**
	 * @param WP_Sitemaps_Provider|false $provider
	 * @param string                     $name
	 * @return WP_Sitemaps_Provider|false
	 */
	public function drop_users_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	public function strip_pingback_header( $headers ) {
		if ( is_array( $headers ) ) {
			unset( $headers['X-Pingback'] );
		}
		return $headers;
	}

	public function strip_pingback_method( $methods ) {
		unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		return $methods;
	}

	/**
	 * Block author-ID enumeration for anonymous visitors. WordPress reads the
	 * `author` query var from POST as well as GET and keeps only its digits,
	 * commas and minus signs, so "1,2" or "1x" resolve to a user just like "1".
	 * Any anonymous `author` value that carries a digit is refused.
	 *
	 * REST requests are left alone: /wp/v2/posts?author=1 filters posts and
	 * never renders an author archive.
	 *
	 * @param array $query_vars Parsed query vars.
	 * @return array
	 */
	public function block_author_enum( $query_vars ) {
		if ( ! is_array( $query_vars ) || ! isset( $query_vars['author'] ) || ! empty( $query_vars['rest_route'] ) || is_user_logged_in() ) {
			return $query_vars;
		}
		// An array value (author[]=1) is flattened so its digits are seen too.
		$author = is_array( $query_vars['author'] ) ? wp_json_encode( $query_vars['author'] ) : $query_vars['author'];
		if ( 1 === preg_match( '/\d/', (string) $author ) ) {
			status_header( 403 );
			nocache_headers();
			exit( 'Forbidden.' );
		}
		return $query_vars;
	}

	/**
	 * Drop the author name and archive URL from oEmbed responses for
	 * anonymous requests; the URL carries the username.
	 *
	 * @param array $data oEmbed response data.
	 * @return array
	 */
	public function strip_oembed_author( $data ) {
		if ( is_array( $data ) && ! is_user_logged_in() ) {
			unset( $data['author_name'], $data['author_url'] );
		}
		return $data;
	}

	public function restrict_rest_user_endpoints( $endpoints ) {
		if ( is_user_logged_in() ) {
			return $endpoints;
		}
		foreach ( array( '/wp/v2/users', '/wp/v2/users/(?P<id>[\d]+)' ) as $route ) {
			if ( isset( $endpoints[ $route ] ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	public function add_security_headers( $headers ) {
		if ( ! is_array( $headers ) ) {
			$headers = array();
		}
		$headers['X-Content-Type-Options'] = 'nosniff';
		$headers['X-Frame-Options']        = 'SAMEORIGIN';
		$headers['Referrer-Policy']        = 'strict-origin-when-cross-origin';
		return $headers;
	}

	public function send_security_headers() {
		if ( headers_sent() ) {
			return;
		}
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
	}

	public function deny_file_edit_caps( $caps, $cap ) {
		// Deny only the built-in code editors — NOT updates/installs, which
		// this deliberately leaves alone so patching still works.
		if ( in_array( $cap, array( 'edit_files', 'edit_plugins', 'edit_themes' ), true ) ) {
			return array( 'do_not_allow' );
		}
		return $caps;
	}

	public function generic_login_error() {
		return __( 'Login failed. Please check your credentials.', 'easycloud-exposure-audit' );
	}
}
