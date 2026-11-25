<?php
/**
 * Remove Exposure Audit settings on uninstall.
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

delete_option( 'easycloud_ea_settings' );
delete_transient( 'easycloud_ea_scan' );
