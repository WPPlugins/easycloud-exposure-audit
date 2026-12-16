<?php
/**
 * Exposure Audit admin screen: hardening toggles, the scan results, and the
 * generated server rule for static exposures. The screen changes no files.
 *
 * The scan makes several requests to this site and walks the uploads folder,
 * so its result is kept for a few minutes and the screen says how old it is.
 */

defined( 'ABSPATH' ) || exit;

class EasyCloud_EA_Admin {

	/** Transient that holds the last scan result. */
	const SCAN_CACHE = 'easycloud_ea_scan';

	/** Seconds a scan result is kept before the screen scans again by itself. */
	const SCAN_TTL = 900;

	/** @var array */
	private $settings;

	public function __construct( array $settings ) {
		$this->settings = $settings;
	}

	public function hooks() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		// options.php checks this capability before saving the settings group.
		add_filter( 'option_page_capability_easycloud_ea_group', array( $this, 'capability' ) );
		add_action( 'admin_init', array( $this, 'register' ) );
		add_action( 'admin_post_easycloud_ea_rescan', array( $this, 'handle_rescan' ) );
		add_filter(
			'plugin_action_links_' . plugin_basename( EASYCLOUD_EA_FILE ),
			array( $this, 'settings_link' )
		);
	}

	public function menu() {
		add_management_page(
			__( 'EasyCloud Exposure Audit', 'easycloud-exposure-audit' ),
			__( 'EasyCloud Exposure Audit', 'easycloud-exposure-audit' ),
			$this->capability(),
			'easycloud-exposure-audit',
			array( $this, 'render' )
		);
	}

	public function register() {
		register_setting(
			'easycloud_ea_group',
			EASYCLOUD_EA_OPTION,
			array( 'sanitize_callback' => array( $this, 'sanitize' ) )
		);
	}

	/**
	 * Who may use the screen. On multisite the scan describes the whole install
	 * (the WordPress root, the main site's backups), so only a network
	 * administrator may.
	 */
	public function capability() {
		return is_multisite() ? 'manage_network_options' : 'manage_options';
	}

	public function settings_link( $links ) {
		$url = admin_url( 'tools.php?page=easycloud-exposure-audit' );
		array_unshift( $links, '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Settings', 'easycloud-exposure-audit' ) . '</a>' );
		return $links;
	}

	public function sanitize( $input ) {
		$keys = array_keys( easycloud_ea_default_settings() );
		$out  = array();
		foreach ( $keys as $k ) {
			$out[ $k ] = empty( $input[ $k ] ) ? 0 : 1;
		}
		return $out;
	}

	/** "Scan again": drop the kept result so the next load of the screen runs a fresh scan. */
	public function handle_rescan() {
		if ( ! current_user_can( $this->capability() ) || ! check_admin_referer( 'easycloud_ea_rescan' ) ) {
			wp_die( esc_html__( 'Not allowed.', 'easycloud-exposure-audit' ), '', array( 'response' => 403 ) );
		}
		delete_transient( self::SCAN_CACHE );
		wp_safe_redirect( admin_url( 'tools.php?page=easycloud-exposure-audit' ) );
		exit;
	}

	/**
	 * The last scan, or a fresh one when none can be reused. A kept result is
	 * reused only when this version made it, in this language, within the last
	 * SCAN_TTL seconds, and every finding has the shape the screen prints.
	 *
	 * @param EasyCloud_EA_Scanner $scanner
	 * @return array{time:int,findings:array,fresh:bool} fresh is true when the scan ran just now
	 */
	private function scan_result( EasyCloud_EA_Scanner $scanner ) {
		$kept = get_transient( self::SCAN_CACHE );
		if ( $this->is_usable_scan( $kept ) ) {
			$kept['fresh'] = false;
			return $kept;
		}
		$findings = $scanner->scan();
		$kept     = array(
			'version'  => EASYCLOUD_EA_VERSION,
			'locale'   => get_user_locale(),
			'time'     => time(), // when the scan finished
			'findings' => $findings,
		);
		set_transient( self::SCAN_CACHE, $kept, self::SCAN_TTL );
		$kept['fresh'] = true;
		return $kept;
	}

	/**
	 * Whether a stored scan can be shown. The transient is stored data read
	 * back later, so nothing about it is trusted: an object cache may ignore its
	 * expiry, and anything else on the site can write to it.
	 *
	 * @param mixed $kept
	 * @return bool
	 */
	private function is_usable_scan( $kept ) {
		if ( ! is_array( $kept ) || ! isset( $kept['version'], $kept['locale'], $kept['time'], $kept['findings'] )
			|| EASYCLOUD_EA_VERSION !== $kept['version'] || get_user_locale() !== $kept['locale']
			|| ! is_int( $kept['time'] ) || ! is_array( $kept['findings'] ) ) {
			return false;
		}
		$age = time() - $kept['time'];
		if ( $age < 0 || $age > self::SCAN_TTL ) {
			return false;
		}
		foreach ( $kept['findings'] as $finding ) {
			if ( ! is_array( $finding ) ) {
				return false;
			}
			foreach ( array( 'id', 'label', 'status', 'detail', 'fix' ) as $key ) {
				if ( ! isset( $finding[ $key ] ) || ! is_string( $finding[ $key ] ) ) {
					return false;
				}
			}
		}
		return true;
	}

	public function render() {
		if ( ! current_user_can( $this->capability() ) ) {
			return;
		}
		$s        = $this->settings;
		$scanner  = new EasyCloud_EA_Scanner();
		$result   = $this->scan_result( $scanner );
		$findings = $result['findings'];
		$statuses = array(
			'ok'      => __( 'OK', 'easycloud-exposure-audit' ),
			'warn'    => __( 'WARN', 'easycloud-exposure-audit' ),
			'fail'    => __( 'FAIL', 'easycloud-exposure-audit' ),
			'unknown' => __( 'UNKNOWN', 'easycloud-exposure-audit' ),
		);
		$needs_rule = false;
		foreach ( $findings as $f ) {
			if ( 'server_rule' === $f['fix'] && 'ok' !== $f['status'] ) {
				$needs_rule = true;
			}
		}
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'EasyCloud Exposure Audit', 'easycloud-exposure-audit' ); ?></h1>

			<h2><?php esc_html_e( 'Exposure scan', 'easycloud-exposure-audit' ); ?></h2>
			<table class="widefat striped">
				<thead><tr>
					<th><?php esc_html_e( 'Check', 'easycloud-exposure-audit' ); ?></th>
					<th><?php esc_html_e( 'Status', 'easycloud-exposure-audit' ); ?></th>
					<th><?php esc_html_e( 'Detail', 'easycloud-exposure-audit' ); ?></th>
					<th><?php esc_html_e( 'Action', 'easycloud-exposure-audit' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $findings as $f ) : ?>
					<tr>
						<td><?php echo esc_html( $f['label'] ); ?></td>
						<td><strong style="color:<?php echo esc_attr( $this->status_color( $f['status'] ) ); ?>"><?php echo esc_html( $statuses[ $f['status'] ] ?? $f['status'] ); ?></strong></td>
						<td><?php echo esc_html( $f['detail'] ); ?></td>
						<td>
							<?php if ( 'manual' === $f['fix'] && 'ok' !== $f['status'] ) : ?>
								<span class="description"><?php esc_html_e( 'Remove this file yourself', 'easycloud-exposure-audit' ); ?></span>
							<?php elseif ( 'server_rule' === $f['fix'] && 'ok' !== $f['status'] ) : ?>
								<span class="description"><?php esc_html_e( 'Needs server rule (below)', 'easycloud-exposure-audit' ); ?></span>
							<?php else : ?>
								&mdash;
							<?php endif; ?>
						</td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="easycloud_ea_rescan">
				<?php wp_nonce_field( 'easycloud_ea_rescan' ); ?>
				<p>
					<?php
					if ( $result['fresh'] ) {
						esc_html_e( 'Scanned just now.', 'easycloud-exposure-audit' );
					} else {
						/* translators: %s: a length of time, such as "5 mins" */
						echo esc_html( sprintf( __( 'Scanned %s ago. Results are kept for 15 minutes.', 'easycloud-exposure-audit' ), human_time_diff( (int) $result['time'] ) ) );
					}
					?>
					<button class="button button-secondary"><?php esc_html_e( 'Scan again', 'easycloud-exposure-audit' ); ?></button>
				</p>
			</form>

			<?php if ( $needs_rule ) : $snippet = $scanner->server_snippet(); ?>
				<h2><?php esc_html_e( 'Server rule to deploy', 'easycloud-exposure-audit' ); ?></h2>
				<p class="description">
					<?php
					printf(
						/* translators: %s: detected web server name */
						esc_html__( 'Static files (backup archives, .git, logs) are served directly by %s and never reach PHP, so a plugin cannot block them. Deploy this rule at the server to close the exposures above, then re-scan.', 'easycloud-exposure-audit' ),
						'<strong>' . esc_html( $snippet['server'] ) . '</strong>'
					);
					?>
				</p>
				<textarea readonly rows="12" class="large-text code"><?php echo esc_textarea( $snippet['code'] ); ?></textarea>
			<?php endif; ?>

			<form method="post" action="options.php">
				<?php settings_fields( 'easycloud_ea_group' ); ?>
				<h2><?php esc_html_e( 'Runtime hardening', 'easycloud-exposure-audit' ); ?></h2>
				<p class="description"><?php esc_html_e( 'These protections are enforced by the plugin because the requests route through WordPress.', 'easycloud-exposure-audit' ); ?></p>
				<table class="form-table" role="presentation">
					<?php
					$options = array(
						'block_xmlrpc'         => array( __( 'XML-RPC', 'easycloud-exposure-audit' ), __( 'Disable XML-RPC (blocks xmlrpc.php and pingback amplification)', 'easycloud-exposure-audit' ) ),
						'block_user_enum'      => array( __( 'User enumeration', 'easycloud-exposure-audit' ), __( 'Block ?author=N user enumeration', 'easycloud-exposure-audit' ) ),
						'restrict_rest_users'  => array( __( 'REST users', 'easycloud-exposure-audit' ), __( 'Hide the REST users endpoint from anonymous requests', 'easycloud-exposure-audit' ) ),
						'security_headers'     => array( __( 'Security headers', 'easycloud-exposure-audit' ), __( 'Send security headers (nosniff, frame-options, referrer-policy)', 'easycloud-exposure-audit' ) ),
						'hide_version'         => array( __( 'WordPress version', 'easycloud-exposure-audit' ), __( 'Remove the WordPress version generator tag', 'easycloud-exposure-audit' ) ),
						'disable_file_edit'    => array( __( 'File editors', 'easycloud-exposure-audit' ), __( 'Disable the built-in plugin/theme file editors', 'easycloud-exposure-audit' ) ),
						'obscure_login_errors' => array( __( 'Login errors', 'easycloud-exposure-audit' ), __( 'Show a generic login error (no username/password hints)', 'easycloud-exposure-audit' ) ),
					);
					foreach ( $options as $key => $option ) :
						?>
						<tr>
							<th scope="row"><?php echo esc_html( $option[0] ); ?></th>
							<td><label><input type="checkbox" name="<?php echo esc_attr( EASYCLOUD_EA_OPTION ); ?>[<?php echo esc_attr( $key ); ?>]" value="1" <?php checked( ! empty( $s[ $key ] ) ); ?>> <?php echo esc_html( $option[1] ); ?></label></td>
						</tr>
					<?php endforeach; ?>
				</table>
				<?php submit_button(); ?>
			</form>
		</div>
		<?php
	}

	private function status_color( $status ) {
		switch ( $status ) {
			case 'fail':
				return '#d63638';
			case 'warn':
				return '#dba617';
			case 'unknown':
				return '#787c82';
			default:
				return '#00a32a';
		}
	}
}
