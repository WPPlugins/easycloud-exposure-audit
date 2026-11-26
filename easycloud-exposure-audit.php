<?php
/**
 * Plugin Name:       EasyCloud Exposure Audit
 * Plugin URI:        https://easycloud.ws/exposure-audit
 * Description:       Detects the classic WordPress exposures (downloadable backup archives, PHP in uploads, stray wp-config copies, XML-RPC abuse, user enumeration) and hardens what a plugin safely can. It enforces what routes through PHP, reports stray files for you to remove, and writes the exact nginx or Apache rule for static exposures it can only detect.
 * Version:           1.0.7
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Easy Cloud Solutions
 * Author URI:        https://easycloudsolutions.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       easycloud-exposure-audit
 *
 * Enforcement reality (why this plugin is honest about its limits):
 *  - Requests that route THROUGH WordPress (xmlrpc.php, ?author=N, the REST
 *    users endpoint, wp-login) CAN be blocked in PHP. Exposure Audit blocks these.
 *  - STATIC files served directly by the web server (a backup .zip under
 *    uploads, a debug.log) never reach PHP on nginx, so a plugin cannot
 *    intercept them. Exposure Audit DETECTS these by self-request, REPORTS stray
 *    files for an administrator to remove, and EMITS the exact nginx/Apache
 *    rule to block the rest. It never deletes a file, and it never pretends to
 *    have blocked something it hasn't.
 */

defined( 'ABSPATH' ) || exit;

define( 'EASYCLOUD_EA_VERSION', '1.0.7' );
define( 'EASYCLOUD_EA_FILE', __FILE__ );
define( 'EASYCLOUD_EA_DIR', plugin_dir_path( __FILE__ ) );
define( 'EASYCLOUD_EA_OPTION', 'easycloud_ea_settings' );

require_once EASYCLOUD_EA_DIR . 'includes/class-scanner.php';
require_once EASYCLOUD_EA_DIR . 'includes/class-hardener.php';
require_once EASYCLOUD_EA_DIR . 'includes/class-admin.php';

function easycloud_ea_default_settings() {
	return array(
		'block_xmlrpc'        => 1,
		'block_user_enum'     => 1,
		'restrict_rest_users' => 1,
		'security_headers'    => 1,
		'hide_version'        => 1,
		'disable_file_edit'   => 1,
		'obscure_login_errors'=> 1,
	);
}

function easycloud_ea_get_settings() {
	$saved = get_option( EASYCLOUD_EA_OPTION, array() );
	return wp_parse_args( is_array( $saved ) ? $saved : array(), easycloud_ea_default_settings() );
}

function easycloud_ea_boot() {
	$settings = easycloud_ea_get_settings();

	// Runtime hardening (PHP-enforceable protections) runs on every request.
	( new EasyCloud_EA_Hardener( $settings ) )->hooks();

	if ( is_admin() ) {
		( new EasyCloud_EA_Admin( $settings ) )->hooks();
	}
}
add_action( 'plugins_loaded', 'easycloud_ea_boot' );

register_activation_hook( __FILE__, function () {
	add_option( EASYCLOUD_EA_OPTION, easycloud_ea_default_settings() );
} );
