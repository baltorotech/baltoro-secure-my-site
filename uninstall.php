<?php
/**
 * Removes all plugin data when the plugin is deleted.
 *
 * @package SWPH
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/src/Autoloader.php';
\SWPH\Autoloader::register();

// First, while the site's key still exists, tell BaltoroTech the plugin was
// deleted (only if the site is connected). The request doesn't wait for a
// reply, and nothing here may stop the deletes below.
try {
	if ( ! defined( 'SWPH_VERSION' ) ) {
		define( 'SWPH_VERSION', (string) get_file_data( __DIR__ . '/baltoro-secure-my-site.php', array( 'Version' => 'Version' ) )['Version'] );
	}
	\SWPH\Connect\Connect::event( 'uninstalled' );
} catch ( \Throwable $swph_error ) {
	unset( $swph_error );
}

/**
 * Delete this plugin's options on the current site.
 */
function swph_uninstall_site() {
	global $wpdb;
	// Options all use the swph_ prefix, including the push key pair (swph_push_vapid).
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
// The activity log. A Pro add-on that is still installed shares it, and removes
// it with its own clean-up, unless it was never turned on and so has none.
$swph_pro_file = \SWPH\Log\LegacyPro::FOLDER . '/baltoro-secure-my-site-pro.php';
if ( ! file_exists( WP_PLUGIN_DIR . '/' . $swph_pro_file ) || ! is_uninstallable_plugin( $swph_pro_file ) ) {
	\SWPH\Log\Store::drop();
}
foreach ( array( 'swph_device_salt', 'swph_2fa_totp', 'swph_2fa_totp_pending', 'swph_2fa_email_on', 'swph_2fa_backup', 'swph_2fa_email', 'swph_2fa_login', 'swph_2fa_email_ok', 'swph_pro_note_dismissed', 'swph_push_subs', 'swph_leaked_password', 'swph_password_checked' ) as $swph_meta_key ) {
	delete_metadata( 'user', 0, $swph_meta_key, '', true );
}
foreach ( array( 'swph_connect_beat', 'swph_alerts_digest', 'swph_alerts_weekly', 'swph_vulns_pull', 'swph_vulns_soon' ) as $swph_hook ) {
	wp_clear_scheduled_hook( $swph_hook );
}

// The must-use approval gate and its key. Leaving the key would switch approvals
// back on, with no owner, if the plugin were installed again.
if ( defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/swph-gate.php' ) ) {
	wp_delete_file( WPMU_PLUGIN_DIR . '/swph-gate.php' );
}
\SWPH\ConfigWriter::delete_block( \SWPH\ConfigWriter::WP_CONFIG, 'gate-key' );
\SWPH\ConfigWriter::delete_block( \SWPH\ConfigWriter::WP_CONFIG, 'debug-display' );
if ( \SWPH\ConfigWriter::supports_htaccess() ) {
	\SWPH\ConfigWriter::delete_block( \SWPH\ConfigWriter::HTACCESS, 'hardening' );
}

// Extended protection: the data folder goes, which switches it off, then any
// config block left by an earlier deactivation that couldn't remove it. The
// small baltoro-firewall.php file stays, because a cached .user.ini can point
// at it for a few minutes; without the plugin it does nothing.
foreach ( array( 'config.php', 'queue.php', 'index.php', '.htaccess' ) as $swph_file ) {
	if ( file_exists( WP_CONTENT_DIR . '/swph-firewall/' . $swph_file ) ) {
		wp_delete_file( WP_CONTENT_DIR . '/swph-firewall/' . $swph_file );
	}
}
if ( is_dir( WP_CONTENT_DIR . '/swph-firewall' ) ) {
	@rmdir( WP_CONTENT_DIR . '/swph-firewall' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Only if empty.
}
$swph_extended = get_site_option( 'swph_extended', array() );
$swph_known    = is_array( $swph_extended ) && isset( $swph_extended['files'] ) && is_array( $swph_extended['files'] ) ? $swph_extended['files'] : array();
foreach ( array( \SWPH\ConfigWriter::USER_INI, \SWPH\ConfigWriter::HTACCESS ) as $swph_type ) {
	$swph_path = isset( $swph_known[ $swph_type ] ) ? (string) $swph_known[ $swph_type ] : \SWPH\ConfigWriter::path( $swph_type );
	if ( null !== $swph_path && ! is_file( $swph_path ) ) {
		// Saved by a web request; WP-CLI can see the file under another path.
		$swph_path = \SWPH\ConfigWriter::path( $swph_type );
	}
	if ( null !== $swph_path && is_readable( $swph_path ) && false !== strpos( (string) file_get_contents( $swph_path ), 'BEGIN SWPH firewall' ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		\SWPH\ConfigWriter::delete_block( $swph_type, 'firewall', $swph_path );
	}
}
