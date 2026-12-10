<?php
/**
 * Turns checks into a score out of 100.
 *
 * @package SWPH
 */

namespace SWPH\Score;

defined( 'ABSPATH' ) || exit;

/**
 * A passed check earns its points, a warning earns half and a failure none.
 * Information-only checks, such as obscurity measures, don't count.
 */
final class Score {

	/**
	 * Score out of 100.
	 *
	 * @param array[] $checks Checks built with Checks::make().
	 */
	public static function of( array $checks ): int {
		$total  = 0;
		$earned = 0.0;
		foreach ( $checks as $check ) {
			$weight = max( 0, (int) ( $check['weight'] ?? 0 ) );
			$status = (string) ( $check['status'] ?? '' );
			if ( 0 === $weight || Checks::INFO === $status ) {
				continue;
			}
			$total += $weight;
			if ( Checks::PASS === $status ) {
				$earned += $weight;
			} elseif ( Checks::WARN === $status ) {
				$earned += $weight / 2;
			}
		}
		return 0 === $total ? 100 : (int) floor( 100 * $earned / $total );
	}

	/**
	 * A word for a score.
	 *
	 * @param int $score Score.
	 */
	public static function label( int $score ): string {
		if ( $score >= 90 ) {
			return __( 'Excellent', 'baltoro-secure-my-site' );
		}
		if ( $score >= 80 ) {
			return __( 'Good', 'baltoro-secure-my-site' );
		}
		if ( $score >= 60 ) {
			return __( 'Needs work', 'baltoro-secure-my-site' );
		}
		return __( 'At risk', 'baltoro-secure-my-site' );
	}

	/**
	 * Count checks by status.
	 *
	 * @param array[] $checks Checks.
	 * @return array<string,int>
	 */
	public static function counts( array $checks ): array {
		$out = array(
			Checks::PASS => 0,
			Checks::WARN => 0,
			Checks::FAIL => 0,
			Checks::INFO => 0,
		);
		foreach ( $checks as $check ) {
			$status = (string) ( $check['status'] ?? '' );
			if ( isset( $out[ $status ] ) ) {
				++$out[ $status ];
			}
		}
		return $out;
	}
}
