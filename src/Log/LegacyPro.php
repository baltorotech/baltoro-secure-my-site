<?php
/**
 * Running next to a Pro add-on that has an activity log of its own.
 *
 * @package SWPH
 */

namespace SWPH\Log;

defined( 'ABSPATH' ) || exit;

/**
 * Pro 1.0 came with the log before it was part of this plugin. Both would
 * record every event twice in the same table, so Pro's copy is left out here,
 * while its longer history and its Slack and webhook alerts carry on.
 */
final class LegacyPro {

	/**
	 * Folder of the Pro add-on.
	 */
	const FOLDER = 'baltoro-secure-my-site-pro';

	/**
	 * Pro's recorder. Pro lists it only while a licence or trial is active.
	 */
	const RECORDER = 'SWPH\Pro\Log\Recorder';

	/**
	 * Pro's modules that this plugin now does itself.
	 */
	const REPLACED = array( self::RECORDER, 'SWPH\Pro\Log\Upkeep', 'SWPH\Pro\Admin\ActivityPage' );

	/**
	 * Leave Pro's copy of the log out of the modules to load.
	 *
	 * @param array<int|string,mixed> $modules Module class names.
	 * @return array<int|string,mixed>
	 */
	public static function take_over( array $modules ): array {
		if ( in_array( self::RECORDER, $modules, true ) ) {
			add_filter( 'swph_log_retention_days', array( __CLASS__, 'days' ) );
			add_action( 'swph_log_event', array( __CLASS__, 'pass_on' ) );
		}
		return array_diff( $modules, self::REPLACED );
	}

	/**
	 * Pro keeps a year.
	 *
	 * @param mixed $days Days so far.
	 */
	public static function days( $days ): int {
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Pro 1.0's own filter, for sites that set it.
		return max( (int) $days, (int) apply_filters( 'bsmsp_log_retention_days', 365 ) );
	}

	/**
	 * Tell Pro's alerts about an event. Pro 1.0 names the changed settings from
	 * "keys" only, so the weakened ones go back in there, first.
	 *
	 * @param array<string,mixed> $row The stored event.
	 */
	public static function pass_on( $row ): void {
		$weakened = (string) ( $row['context']['weakened'] ?? '' );
		if ( '' !== $weakened ) {
			$row['context']['keys'] = implode( ', ', array_filter( array( $weakened, (string) ( $row['context']['keys'] ?? '' ) ), 'strlen' ) );
		}
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- The action Pro 1.0's alerts listen to.
		do_action( 'bsmsp_event', $row );
	}

	/**
	 * Whether a plugin file belongs to the Pro add-on.
	 *
	 * @param string $plugin Plugin file, relative to the plugins folder.
	 */
	public static function is_file( string $plugin ): bool {
		return 0 === strpos( $plugin, self::FOLDER . '/' );
	}
}
