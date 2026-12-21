<?php
/**
 * Recent firewall blocks.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Keeps the last 100 requests the firewall blocked or logged, and a count
 * per day for the last 30 days, in one option that is not autoloaded.
 *
 * An entry holds the time, IP address, method, path (no query string), the
 * rule and where it matched (such as "query:id"). The matched value itself
 * is never stored: it can hold personal data, and the rule id is enough to
 * find a false positive. One write per request at most, and during a
 * flood none after the first 30 in a minute, so an attacker can't turn the
 * firewall into a database load. Day totals are therefore a lower bound
 * on sites without a persistent object cache.
 */
final class Log {

	const OPTION   = 'swph_firewall_log';
	const KEEP     = 100;
	const DAYS     = 30;
	const PER_MIN  = 30;
	const MAX_PATH = 200;

	/**
	 * Record one request.
	 *
	 * @param array<string,string> $hit     Engine match: rule, target, name.
	 * @param array<string,mixed>  $request Snapshot.
	 * @param string               $ip      Visitor IP.
	 * @param bool                 $blocked Whether it was blocked (or only logged).
	 * @param int                  $now     Unix time.
	 */
	public static function add( array $hit, array $request, string $ip, bool $blocked, int $now ): void {
		$log    = self::get();
		$recent = 0;
		foreach ( $log['entries'] as $entry ) {
			if ( (int) $entry['t'] > $now - 60 ) {
				++$recent;
			}
		}
		// During a flood, stop writing for the rest of the minute. With a
		// persistent object cache the blocks are still counted there and
		// added to the day's total with the next write.
		if ( $recent >= self::PER_MIN ) {
			if ( $blocked && wp_using_ext_object_cache() ) {
				wp_cache_add( 'fw_overflow', 0, 'swph' );
				wp_cache_incr( 'fw_overflow', 1, 'swph' );
			}
			return;
		}

		$extra = 0;
		if ( wp_using_ext_object_cache() ) {
			$extra = (int) wp_cache_get( 'fw_overflow', 'swph' );
			if ( $extra > 0 ) {
				wp_cache_delete( 'fw_overflow', 'swph' );
			}
		}
		$day                 = gmdate( 'Y-m-d', $now );
		$log['days'][ $day ] = (int) ( $log['days'][ $day ] ?? 0 ) + ( $blocked ? 1 : 0 ) + $extra;
		if ( count( $log['days'] ) > self::DAYS ) {
			ksort( $log['days'] );
			$log['days'] = array_slice( $log['days'], -self::DAYS, null, true );
		}

		array_unshift(
			$log['entries'],
			array(
				't'      => $now,
				'ip'     => $ip,
				'method' => substr( (string) preg_replace( '/[^A-Z]/', '', (string) $request['method'] ), 0, 10 ),
				'path'   => self::clean( (string) $request['path'], self::MAX_PATH ),
				'rule'   => self::clean( $hit['rule'], 64 ),
				'where'  => self::clean( $hit['target'] . ( '' === $hit['name'] ? '' : ':' . $hit['name'] ), 100 ),
				'action' => $blocked ? 'blocked' : 'logged',
			)
		);
		$log['entries'] = array_slice( $log['entries'], 0, self::KEEP );
		self::put( $log );
	}

	/**
	 * The log: entries (newest first) and days (date => blocks).
	 *
	 * @return array{entries:array<int,array<string,mixed>>,days:array<string,int>}
	 */
	public static function get(): array {
		$log = Settings::is_network() ? get_site_option( self::OPTION, array() ) : get_option( self::OPTION, array() );
		$log = is_array( $log ) ? $log : array();
		return array(
			'entries' => array_values( array_filter( (array) ( $log['entries'] ?? array() ), 'is_array' ) ),
			'days'    => array_map( 'intval', (array) ( $log['days'] ?? array() ) ),
		);
	}

	/**
	 * Blocks in the last N days.
	 *
	 * @param int $days Days, today included.
	 * @param int $now  Unix time.
	 */
	public static function blocked_since( int $days, int $now ): int {
		$total = 0;
		$from  = gmdate( 'Y-m-d', $now - ( $days - 1 ) * 86400 );
		foreach ( self::get()['days'] as $day => $count ) {
			if ( $day >= $from ) {
				$total += $count;
			}
		}
		return $total;
	}

	/**
	 * Blocked requests in the last few seconds, from the kept entries. A lower
	 * bound during a flood, when writes pause for the rest of each minute.
	 *
	 * @param int $seconds Window.
	 * @param int $now     Unix time.
	 */
	public static function blocked_within( int $seconds, int $now ): int {
		$count = 0;
		foreach ( self::get()['entries'] as $entry ) {
			if ( 'blocked' === ( $entry['action'] ?? '' ) && (int) ( $entry['t'] ?? 0 ) > $now - $seconds ) {
				++$count;
			}
		}
		return $count;
	}

	/**
	 * Empty the log.
	 */
	public static function clear(): void {
		if ( Settings::is_network() ) {
			delete_site_option( self::OPTION );
		} else {
			delete_option( self::OPTION );
		}
	}

	/**
	 * Keep printable text only, cut to a length.
	 *
	 * @param string $text Text.
	 * @param int    $max  Bytes.
	 */
	private static function clean( string $text, int $max ): string {
		return substr( (string) preg_replace( '/[^\x20-\x7e]/', '?', $text ), 0, $max );
	}

	/**
	 * Save the log.
	 *
	 * @param array<string,mixed> $log Log.
	 */
	private static function put( array $log ): void {
		if ( Settings::is_network() ) {
			update_site_option( self::OPTION, $log );
		} else {
			update_option( self::OPTION, $log, false );
		}
	}
}
