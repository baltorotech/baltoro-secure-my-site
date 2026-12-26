<?php
/**
 * Automatic updates for plugins, through WordPress's own setting.
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

defined( 'ABSPATH' ) || exit;

/**
 * Reads and changes WordPress's auto_update_plugins list, the same one the
 * Plugins screen's "Enable auto-updates" links use, so the two always agree.
 * This plugin never turns its own auto-updates on unless an admin ticks the
 * box for it.
 */
final class AutoUpdates {

	/**
	 * This plugin's basename, as WordPress lists it.
	 */
	public static function self(): string {
		return plugin_basename( SWPH_FILE );
	}

	/**
	 * This plugin, and its Pro add-on when that is active.
	 *
	 * @return string[]
	 */
	public static function own(): array {
		return defined( 'BSMSP_FILE' ) ? array( self::self(), plugin_basename( (string) constant( 'BSMSP_FILE' ) ) ) : array( self::self() );
	}

	/**
	 * Whether WordPress lets plugins update themselves here: off when
	 * AUTOMATIC_UPDATER_DISABLED is set or a plugin turns the feature off.
	 */
	public static function allowed(): bool {
		return function_exists( 'wp_is_auto_update_enabled_for_type' ) && wp_is_auto_update_enabled_for_type( 'plugin' );
	}

	/**
	 * Whether this user can change plugin auto-updates. On multisite the list
	 * is shared by every site, so it takes a super admin.
	 */
	public static function can_change(): bool {
		return current_user_can( is_multisite() ? 'manage_network_plugins' : 'update_plugins' ) || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * Plugins with auto-updates on.
	 *
	 * @return string[]
	 */
	public static function list(): array {
		$list = get_site_option( 'auto_update_plugins', array() );
		return is_array( $list ) ? array_values( array_filter( $list, 'is_string' ) ) : array();
	}

	/**
	 * Whether a plugin updates itself.
	 *
	 * @param string $plugin Basename; this plugin by default.
	 */
	public static function on( string $plugin = '' ): bool {
		return in_array( '' === $plugin ? self::self() : $plugin, self::list(), true );
	}

	/**
	 * Whether this plugin, and Pro when it is active, update themselves.
	 */
	public static function own_on(): bool {
		return array() === array_diff( self::own(), self::list() );
	}

	/**
	 * Turn this plugin's auto-updates on or off, and Pro's with them.
	 *
	 * @param bool $on On.
	 */
	public static function set( bool $on ): void {
		$list = array_values( array_diff( self::list(), self::own() ) );
		if ( $on ) {
			$list = array_merge( $list, self::own() );
		}
		update_site_option( 'auto_update_plugins', $list );
	}

	/**
	 * What the switch says.
	 */
	public static function label(): string {
		return count( self::own() ) > 1
			? __( 'Keep Baltoro Secure My Site and Pro updated automatically', 'baltoro-secure-my-site' )
			: __( 'Keep Baltoro Secure My Site updated automatically', 'baltoro-secure-my-site' );
	}

	/**
	 * Installed plugins that don't update themselves, by basename => name.
	 *
	 * @return array<string,string>
	 */
	public static function off(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$list = self::list();
		$out  = array();
		foreach ( get_plugins() as $file => $data ) {
			if ( ! in_array( $file, $list, true ) ) {
				$out[ $file ] = (string) ( $data['Name'] ?? $file );
			}
		}
		return $out;
	}
}
