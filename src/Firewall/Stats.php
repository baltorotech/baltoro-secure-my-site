<?php
/**
 * The last week of firewall work, for the dashboard widget.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * Sums the firewall log into what the widget shows: blocks per day for the
 * last 7 days, the kinds of attack blocked most, the IPs blocked most and
 * login lockouts. Reads only; the log does the counting.
 */
final class Stats {

	/**
	 * Days shown.
	 */
	const DAYS = 7;

	/**
	 * Kinds of attack, by built-in rule id. Downloaded rules are "known".
	 */
	const GROUPS = array(
		'sql'      => array( 'base-sqli-' ),
		'xss'      => array( 'base-xss-' ),
		'code'     => array( 'base-php-', 'base-wrappers', 'base-shellshock' ),
		'files'    => array( 'base-traversal', 'base-config-', 'base-probe-files', 'base-upgrade-folder', 'base-cloud-metadata' ),
		'takeover' => array( 'base-wp-' ),
		'uploads'  => array( 'base-upload-' ),
	);

	/**
	 * The kind of attack a rule stops.
	 *
	 * @param string $rule Rule id.
	 * @return string sql, xss, code, files, takeover, uploads, known (feed rules) or tools.
	 */
	public static function group_of( string $rule ): string {
		if ( 0 !== strpos( $rule, 'base-' ) ) {
			return 'known';
		}
		foreach ( self::GROUPS as $group => $prefixes ) {
			foreach ( $prefixes as $prefix ) {
				if ( 0 === strpos( $rule, $prefix ) ) {
					return $group;
				}
			}
		}
		return 'tools';
	}

	/**
	 * The last 7 days, today included.
	 *
	 * @param array<string,mixed> $log Log::get().
	 * @param int                 $now Unix time.
	 * @return array{total:int,days:array<string,int>,rules:array<string,int>,groups:array<string,int>,ips:array<string,int>,locks:int}
	 */
	public static function week( array $log, int $now ): array {
		$days = array();
		for ( $i = self::DAYS - 1; $i >= 0; $i-- ) {
			$day          = gmdate( 'Y-m-d', $now - $i * 86400 );
			$days[ $day ] = max( 0, (int) ( $log['days'][ $day ] ?? 0 ) );
		}
		$rules = self::sum( (array) ( $log['rules'] ?? array() ), $days );
		$ips   = self::sum( (array) ( $log['ips'] ?? array() ), $days );
		$locks = 0;
		foreach ( (array) ( $log['locks'] ?? array() ) as $day => $count ) {
			if ( isset( $days[ $day ] ) ) {
				$locks += max( 0, (int) $count );
			}
		}
		$groups = array();
		foreach ( $rules as $rule => $count ) {
			$group            = self::group_of( (string) $rule );
			$groups[ $group ] = ( $groups[ $group ] ?? 0 ) + $count;
		}
		return array(
			'total'  => array_sum( $days ),
			'days'   => $days,
			'rules'  => $rules,
			'groups' => self::sorted( $groups ),
			'ips'    => self::sorted( $ips ),
			'locks'  => $locks,
		);
	}

	/**
	 * Add up date => key => count maps over the given days.
	 *
	 * @param array<string,mixed> $by_day Date => key => count.
	 * @param array<string,int>   $days   Days to include (keys).
	 * @return array<string,int>
	 */
	private static function sum( array $by_day, array $days ): array {
		$out = array();
		foreach ( $by_day as $day => $counts ) {
			if ( ! isset( $days[ $day ] ) || ! is_array( $counts ) ) {
				continue;
			}
			foreach ( $counts as $key => $count ) {
				$key         = (string) $key;
				$out[ $key ] = ( $out[ $key ] ?? 0 ) + max( 0, (int) $count );
			}
		}
		return $out;
	}

	/**
	 * Largest first; ties by key so the order is stable.
	 *
	 * @param array<string,int> $counts Key => count.
	 * @return array<string,int>
	 */
	private static function sorted( array $counts ): array {
		$keys = array_map( 'strval', array_keys( $counts ) );
		$vals = array_values( $counts );
		array_multisort( $vals, SORT_DESC, SORT_NUMERIC, $keys, SORT_ASC, SORT_STRING );
		return array_combine( $keys, $vals );
	}
}
