<?php
/**
 * Atomic failure counters in fixed time windows.
 *
 * @package SWPH\Login
 */

namespace SWPH\Login;

defined( 'ABSPATH' ) || exit;

/**
 * Counts events per key per window without read-then-write races.
 *
 * With a persistent object cache it uses wp_cache_add() and wp_cache_incr(),
 * which are atomic there. Otherwise it uses one INSERT ... ON DUPLICATE KEY
 * UPDATE on the main site's options table, which is atomic in MySQL.
 */
final class Counter {

	const GROUP  = 'swph_ll';
	const PREFIX = 'swph_llc_';

	/**
	 * Add one to a counter and return the new total for this window.
	 *
	 * @param string $key    Counter key, already hashed.
	 * @param int    $window Window length in seconds.
	 * @param int    $amount How much to add.
	 */
	public static function hit( string $key, int $window, int $amount = 1 ): int {
		$name = self::name( $key, $window );
		if ( wp_using_ext_object_cache() ) {
			wp_cache_add( $name, 0, self::GROUP, $window * 2 );
			$value = wp_cache_incr( $name, $amount, self::GROUP );
			return false === $value ? $amount : (int) $value;
		}
		global $wpdb;
		$table = $wpdb->base_prefix . 'options';
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Atomic increment; table name is core's.
		$wpdb->query( $wpdb->prepare( "INSERT INTO {$table} (option_name, option_value, autoload) VALUES (%s, %d, 'off') ON DUPLICATE KEY UPDATE option_value = option_value + %d", $name, $amount, $amount ) );
		$value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$table} WHERE option_name = %s", $name ) );
		// phpcs:enable
		return (int) $value;
	}

	/**
	 * Current total for this window.
	 *
	 * @param string $key    Counter key.
	 * @param int    $window Window length in seconds.
	 */
	public static function get( string $key, int $window ): int {
		$name = self::name( $key, $window );
		if ( wp_using_ext_object_cache() ) {
			return (int) wp_cache_get( $name, self::GROUP );
		}
		global $wpdb;
		$table = $wpdb->base_prefix . 'options';
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$table} WHERE option_name = %s", $name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Reset a counter for this window.
	 *
	 * @param string $key    Counter key.
	 * @param int    $window Window length in seconds.
	 */
	public static function clear( string $key, int $window ): void {
		$name = self::name( $key, $window );
		if ( wp_using_ext_object_cache() ) {
			wp_cache_delete( $name, self::GROUP );
			return;
		}
		global $wpdb;
		$wpdb->delete( $wpdb->base_prefix . 'options', array( 'option_name' => $name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/**
	 * Delete counters from finished windows. Runs daily.
	 */
	public static function prune(): void {
		if ( wp_using_ext_object_cache() ) {
			return;
		}
		global $wpdb;
		$table = $wpdb->base_prefix . 'options';
		$names = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$table} WHERE option_name LIKE %s LIMIT 5000", $wpdb->esc_like( self::PREFIX ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		foreach ( $names as $name ) {
			$parts = explode( '_', (string) $name );
			$end   = (int) end( $parts );
			if ( $end < time() ) {
				$wpdb->delete( $table, array( 'option_name' => $name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			}
		}
	}

	/**
	 * Storage name: key plus the end time of the current window.
	 *
	 * @param string $key    Counter key.
	 * @param int    $window Window length in seconds.
	 */
	private static function name( string $key, int $window ): string {
		$window = max( 60, $window );
		$end    = ( intdiv( time(), $window ) + 1 ) * $window;
		return self::PREFIX . $key . '_' . $end;
	}
}
