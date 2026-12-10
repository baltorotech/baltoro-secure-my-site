<?php
/**
 * Removes all plugin data when the plugin is deleted.
 *
 * @package SWPH
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * Delete this plugin's options on the current site.
 */
function swph_uninstall_site() {
	global $wpdb;
	// Options all use the swph_ prefix.
	$names = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( 'swph_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	foreach ( $names as $name ) {
		delete_option( $name );
	}
	// Transients, such as the per-user flash messages, and site transients, which
	// live in the options table on single sites.
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_swph_' ) . '%', $wpdb->esc_like( '_transient_timeout_swph_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_site_transient_swph_' ) . '%', $wpdb->esc_like( '_site_transient_timeout_swph_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
}

global $wpdb;

if ( is_multisite() ) {
	foreach ( get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	) as $swph_site_id ) {
		switch_to_blog( (int) $swph_site_id );
		swph_uninstall_site();
		restore_current_blog();
	}
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->sitemeta} WHERE meta_key LIKE %s OR meta_key LIKE %s OR meta_key LIKE %s", $wpdb->esc_like( 'swph_' ) . '%', $wpdb->esc_like( '_site_transient_swph_' ) . '%', $wpdb->esc_like( '_site_transient_timeout_swph_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
} else {
	swph_uninstall_site();
}
foreach ( array( 'swph_device_salt', 'swph_2fa_totp', 'swph_2fa_totp_pending', 'swph_2fa_email_on', 'swph_2fa_backup', 'swph_2fa_email', 'swph_2fa_login', 'swph_2fa_email_ok' ) as $swph_meta_key ) {
	delete_metadata( 'user', 0, $swph_meta_key, '', true );
}

// The must-use approval gate and its key. Leaving the key would switch approvals
// back on, with no owner, if the plugin were installed again.
if ( defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/swph-gate.php' ) ) {
	wp_delete_file( WPMU_PLUGIN_DIR . '/swph-gate.php' );
}
require_once __DIR__ . '/src/Autoloader.php';
\SWPH\Autoloader::register();
\SWPH\ConfigWriter::delete_block( \SWPH\ConfigWriter::WP_CONFIG, 'gate-key' );
\SWPH\ConfigWriter::delete_block( \SWPH\ConfigWriter::WP_CONFIG, 'debug-display' );
if ( \SWPH\ConfigWriter::supports_htaccess() ) {
	\SWPH\ConfigWriter::delete_block( \SWPH\ConfigWriter::HTACCESS, 'hardening' );
}
