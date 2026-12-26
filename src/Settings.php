<?php
/**
 * Settings store with safe defaults, reset, and wp-config.php overrides.
 *
 * @package SWPH
 */

namespace SWPH;

defined( 'ABSPATH' ) || exit;

/**
 * One option holds every setting, so reads cost a single autoloaded option.
 *
 * Modules declare defaults through the `swph_setting_defaults` filter. A module
 * can always be switched off from wp-config.php with SWPH_DISABLE_<MODULE>, so a
 * site owner who is locked out of the dashboard can still undo any change.
 */
final class Settings {

	/**
	 * Option name.
	 */
	const OPTION = 'swph_settings';

	/**
	 * Cached settings for this request.
	 *
	 * @var array|null
	 */
	private static $cache = null;

	/**
	 * Default values for every known setting.
	 *
	 * @return array
	 */
	public static function defaults(): array {
		/**
		 * Filters setting defaults. Modules add their keys here.
		 *
		 * @param array $defaults Map of setting key to default value.
		 */
		$defaults = apply_filters( 'swph_setting_defaults', array() );
		return is_array( $defaults ) ? $defaults : array();
	}

	/**
	 * Whether settings are stored network-wide.
	 */
	public static function is_network(): bool {
		if ( ! is_multisite() ) {
			return false;
		}
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		return is_plugin_active_for_network( plugin_basename( SWPH_FILE ) );
	}

	/**
	 * All stored settings merged over defaults.
	 *
	 * @return array
	 */
	public static function all(): array {
		if ( null === self::$cache ) {
			$stored      = self::is_network() ? get_site_option( self::OPTION, array() ) : get_option( self::OPTION, array() );
			self::$cache = is_array( $stored ) ? $stored : array();
		}
		// Defaults are merged on every read, not cached: modules add theirs while
		// they register, and an early read must not hide the ones added later.
		return array_merge( self::defaults(), self::$cache );
	}

	/**
	 * Get one setting.
	 *
	 * @param string $key      Setting key.
	 * @param mixed  $fallback Value if the key is unknown.
	 * @return mixed
	 */
	public static function get( string $key, $fallback = null ) {
		$all = self::all();
		return array_key_exists( $key, $all ) ? $all[ $key ] : $fallback;
	}

	/**
	 * Save one setting. Only keys with a declared default are accepted.
	 *
	 * @param string $key   Setting key.
	 * @param mixed  $value New value.
	 * @return bool Whether the key was accepted.
	 */
	public static function set( string $key, $value ): bool {
		$defaults = self::defaults();
		if ( ! array_key_exists( $key, $defaults ) ) {
			return false;
		}
		$all         = self::all();
		$all[ $key ] = $value;
		self::write( array_intersect_key( $all, $defaults ) );
		return true;
	}

	/**
	 * Put every setting back to how it was when the plugin was installed.
	 */
	public static function reset(): void {
		/**
		 * Filters the settings a reset stores: the ones a new install starts
		 * with where they differ from the defaults.
		 *
		 * @param array $settings Map of setting key to value.
		 */
		$initial = apply_filters( 'swph_settings_initial', array() );
		$initial = is_array( $initial ) ? array_intersect_key( $initial, self::defaults() ) : array();
		/**
		 * Filters settings a reset keeps, because the current user may not
		 * change them.
		 *
		 * @param array<string,mixed> $kept Setting key => value.
		 */
		self::write( array_merge( $initial, (array) apply_filters( 'swph_reset_kept_settings', array() ) ) );
		do_action( 'swph_settings_reset' );
	}

	/**
	 * Whether a module is on. wp-config.php constants always win.
	 *
	 * @param string $module Module slug, such as "login".
	 */
	public static function module_enabled( string $module ): bool {
		$constant = 'SWPH_DISABLE_' . strtoupper( preg_replace( '/[^a-z0-9]/i', '_', $module ) );
		if ( defined( $constant ) && constant( $constant ) ) {
			return false;
		}
		return (bool) self::get( 'module_' . $module, true );
	}

	/**
	 * Clear the request cache. Used after writes and in tests.
	 */
	public static function flush(): void {
		self::$cache = null;
	}

	/**
	 * Read settings again from the database, past WordPress's own cache for
	 * this request. For code that waited on something slow, during which
	 * another request may have saved.
	 */
	public static function refresh(): void {
		self::forget_cached( self::OPTION );
		self::flush();
	}

	/**
	 * Drop one of our options from WordPress's cache, wherever it is stored.
	 *
	 * @param string $option Option name.
	 */
	public static function forget_cached( string $option ): void {
		if ( self::is_network() ) {
			wp_cache_delete( get_current_network_id() . ':' . $option, 'site-options' );
			return;
		}
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		wp_cache_delete( $option, 'options' );
	}

	/**
	 * Store settings and clear the cache.
	 *
	 * @param array $values Values to store.
	 */
	private static function write( array $values ): void {
		if ( self::is_network() ) {
			update_site_option( self::OPTION, $values );
		} else {
			update_option( self::OPTION, $values, true );
		}
		self::flush();
	}
}
