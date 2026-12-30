<?php
/**
 * Recent firewall blocks.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

use SWPH\Malware\Sealed;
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
 *
 * For the dashboard widget it also keeps, for the last 7 days only, blocks
 * per rule, the IPs that were blocked most (at most 20 a day) and login
 * lockouts per day. These ride on the same single write.
 */
final class Log {

	const OPTION   = 'swph_firewall_log';
	const KEEP     = 100;
	const DAYS     = 30;
	const PER_MIN  = 30;
	const MAX_PATH = 200;

	/**
	 * Days of per-rule, per-IP and lockout counts kept for the widget.
	 */
	const DETAIL_DAYS = 7;

	/**
	 * Most IPs counted per day. Most rules counted per day.
	 */
	const DAY_IPS   = 20;
	const DAY_RULES = 60;

	/**
	 * Fields of an entry whose text the visitor chose.
	 */
	const CHOSEN = array(
		'path'  => 1,
		'where' => 1,
	);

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
		if ( $blocked ) {
			$log['rules'][ $day ] = self::bump( (array) ( $log['rules'][ $day ] ?? array() ), self::clean( $hit['rule'], 64 ), self::DAY_RULES );
			$log['ips'][ $day ]   = self::bump( (array) ( $log['ips'][ $day ] ?? array() ), self::clean( $ip, 45 ), self::DAY_IPS );
			$log['rules']         = self::recent( $log['rules'], $now );
			$log['ips']           = self::recent( $log['ips'], $now );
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
	 * Count a login lockout for the widget. Hooked to swph_lockout, which
	 * fires at most once per lockout, so this is one write per lockout.
	 */
	public static function lockout(): void {
		$now = time();
		$log = self::get();
		// Like the firewall's own writes, at most 30 a minute, so a botnet
		// spread over many IPs can't turn lockouts into a database load.
		$minute = (string) intdiv( $now, 60 );
		$seen   = (int) ( $log['lock_minute'][ $minute ] ?? 0 );
		if ( $seen >= self::PER_MIN ) {
			return;
		}
		$log['lock_minute']   = array( $minute => $seen + 1 );
		$day                  = gmdate( 'Y-m-d', $now );
		$log['locks'][ $day ] = (int) ( $log['locks'][ $day ] ?? 0 ) + 1;
		$log['locks']         = self::recent( $log['locks'], $now );
		self::put( $log );
	}

	/**
	 * The log: entries (newest first), days (date => blocks), and for the last
	 * 7 days rules (date => rule => blocks), ips (date => IP => blocks) and
	 * locks (date => lockouts).
	 *
	 * @return array{entries:array<int,array<string,mixed>>,days:array<string,int>,rules:array<string,array<string,int>>,ips:array<string,array<string,int>>,locks:array<string,int>,lock_minute:array<string,int>}
	 */
	public static function get(): array {
		$log = Settings::is_network() ? get_site_option( self::OPTION, array() ) : get_option( self::OPTION, array() );
		$log = is_array( $log ) ? $log : array();
		return array(
			'entries'     => self::sealed( array_values( array_filter( (array) ( $log['entries'] ?? array() ), 'is_array' ) ), true ),
			'days'        => array_map( 'intval', (array) ( $log['days'] ?? array() ) ),
			'rules'       => self::counts( $log['rules'] ?? array() ),
			'ips'         => self::counts( $log['ips'] ?? array() ),
			'locks'       => array_map( 'intval', (array) ( $log['locks'] ?? array() ) ),
			'lock_minute' => array_map( 'intval', (array) ( $log['lock_minute'] ?? array() ) ),
		);
	}

	/**
	 * Add one to a key in a capped day of counts. When the day is full, a new
	 * key may only take the place of the oldest key seen just once, and starts
	 * at one; if every key was seen more than once, it isn't counted. Counts
	 * shown are therefore never more than the real ones, and a steady
	 * attacker keeps its place among a crowd of one-off visitors.
	 *
	 * @param array<string,int> $counts Key => count.
	 * @param string            $key    Key.
	 * @param int               $cap    Most keys.
	 * @return array<string,int>
	 */
	public static function bump( array $counts, string $key, int $cap ): array {
		if ( isset( $counts[ $key ] ) || count( $counts ) < $cap ) {
			$counts[ $key ] = (int) ( $counts[ $key ] ?? 0 ) + 1;
			return $counts;
		}
		$once = array_search( 1, $counts, true );
		if ( false !== $once ) {
			unset( $counts[ $once ] );
			$counts[ $key ] = 1;
		}
		return $counts;
	}

	/**
	 * Keep only the days of the last week.
	 *
	 * @param array<string,mixed> $days Date => anything.
	 * @param int                 $now  Unix time.
	 * @return array<string,mixed>
	 */
	private static function recent( array $days, int $now ): array {
		$from = gmdate( 'Y-m-d', $now - ( self::DETAIL_DAYS - 1 ) * 86400 );
		return array_filter(
			$days,
			static function ( $day ) use ( $from ) {
				return (string) $day >= $from;
			},
			ARRAY_FILTER_USE_KEY
		);
	}

	/**
	 * Read stored date => key => count maps.
	 *
	 * @param mixed $days Stored value.
	 * @return array<string,array<string,int>>
	 */
	private static function counts( $days ): array {
		$out = array();
		foreach ( (array) $days as $day => $counts ) {
			if ( is_array( $counts ) ) {
				$out[ (string) $day ] = array_map( 'intval', $counts );
			}
		}
		return $out;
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
	 * Seal or open what visitors chose in each entry. The malware scan reads
	 * this row too, and a blocked attack must not look like an infection. The
	 * rest stays readable for an older version.
	 *
	 * @param array<int,array<string,mixed>> $entries Entries.
	 * @param bool                           $open    Open them, or seal them.
	 * @return array<int,array<string,mixed>>
	 */
	private static function sealed( array $entries, bool $open ): array {
		foreach ( $entries as $i => $entry ) {
			$entries[ $i ] = array_merge( $entry, Sealed::every( array_intersect_key( $entry, self::CHOSEN ), $open ) );
		}
		return $entries;
	}

	/**
	 * Seal entries written before 1.3.2: in the network's log, or in a site's
	 * own, which can be left from before the plugin was network-activated.
	 *
	 * @param int $site Site ID, or 0 for the network's.
	 */
	public static function reseal( int $site = 0 ): void {
		if ( $site > 0 && is_multisite() ) {
			switch_to_blog( $site );
		}
		$log     = 0 === $site ? get_site_option( self::OPTION ) : get_option( self::OPTION );
		$entries = is_array( $log ) ? array_filter( (array) ( $log['entries'] ?? array() ), 'is_array' ) : array();
		$sealed  = self::sealed( self::sealed( $entries, true ), false );
		if ( $sealed !== $entries ) {
			$log['entries'] = $sealed;
			if ( 0 === $site ) {
				update_site_option( self::OPTION, $log );
			} else {
				update_option( self::OPTION, $log, false );
			}
		}
		if ( $site > 0 && is_multisite() ) {
			restore_current_blog();
		}
	}

	/**
	 * Save the log.
	 *
	 * @param array<string,mixed> $log Log.
	 */
	private static function put( array $log ): void {
		$log['entries'] = self::sealed( $log['entries'], false );
		if ( Settings::is_network() ) {
			update_site_option( self::OPTION, $log );
		} else {
			update_option( self::OPTION, $log, false );
		}
	}
}
