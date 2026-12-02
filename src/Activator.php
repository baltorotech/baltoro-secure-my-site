<?php
/**
 * Activation and deactivation.
 *
 * @package SWPH
 */

namespace SWPH;

defined( 'ABSPATH' ) || exit;

/**
 * Runs on activation and deactivation, network-wide when needed.
 */
final class Activator {

	/**
	 * Option that stores the installed schema version.
	 */
	const VERSION_OPTION = 'swph_version';

	/**
	 * Activate the plugin.
	 *
	 * @param bool $network_wide Whether activated network-wide on multisite.
	 */
	public static function activate( $network_wide = false ): void {
		if ( is_multisite() && $network_wide ) {
			foreach ( get_sites(
				array(
					'fields' => 'ids',
					'number' => 0,
				)
			) as $site_id ) {
				switch_to_blog( (int) $site_id );
				self::activate_site();
				restore_current_blog();
			}
			return;
		}
		self::activate_site();
	}

	/**
	 * Set up one site.
	 */
	private static function activate_site(): void {
		update_option( self::VERSION_OPTION, SWPH_VERSION, false );
		add_option( 'swph_activation_redirect', 1, '', false );
	}

	/**
	 * Deactivate the plugin. Removes scheduled events but keeps settings.
	 */
	public static function deactivate(): void {
		wp_clear_scheduled_hook( 'swph_hourly' );
		wp_clear_scheduled_hook( 'swph_daily' );
		// The must-use approval gate needs this plugin's admin pages to approve
		// anyone, so it goes when the owner switches the plugin off, and comes back
		// on reactivation. Anyone else switching it off (for example with a bulk
		// action) leaves it running, so a stolen admin session can't remove it.
		$owner_only = class_exists( 'SWPH_Gate_Enforcer', false ) && \SWPH_Gate_Enforcer::armed() && \SWPH_Gate_Enforcer::owner_id() !== get_current_user_id();
		if ( ! $owner_only && defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/swph-gate.php' ) ) {
			wp_delete_file( WPMU_PLUGIN_DIR . '/swph-gate.php' );
		}
	}
}
