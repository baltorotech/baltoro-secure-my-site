<?php
/**
 * The rules in force: base rules plus rules from signed feeds.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Feed rules are compiled once, when a feed is accepted, and kept per source
 * ("free" from this plugin's opt-in feed, "pro" from the Pro add-on), so the
 * firewall reads one option per request and never compiles feed rules on
 * the hot path. When two sources carry the same id, the later source wins.
 */
final class RuleSet {

	/**
	 * Network option: source => compiled rules. One copy for a whole network,
	 * like the feed it comes from. On a single site it is a normal option,
	 * autoloaded, because the firewall reads it on every request.
	 */
	const OPTION = 'swph_firewall_sources';

	/**
	 * Sources in the order they are merged.
	 */
	const SOURCES = array( 'free', 'pro' );

	/**
	 * Every rule that runs on this site, in order: base rules first, then
	 * feed rules, minus any the admin turned off.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public static function active(): array {
		$off = self::disabled();
		$out = array();
		foreach ( self::all() as $rule ) {
			if ( ! in_array( $rule['id'], $off, true ) ) {
				$out[] = $rule;
			}
		}
		return $out;
	}

	/**
	 * Every known rule, including ones turned off.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public static function all(): array {
		$rules = array();
		foreach ( BaseRules::compiled() as $rule ) {
			$rules[ $rule['id'] ] = $rule;
		}
		if ( ! self::feeds_off() ) {
			$stored = self::stored();
			foreach ( self::SOURCES as $source ) {
				// Downloaded free rules count only while the admin is opted in.
				if ( 'free' === $source && ! \SWPH\Rules\Updates::enabled() ) {
					continue;
				}
				foreach ( (array) ( $stored[ $source ] ?? array() ) as $rule ) {
					if ( self::valid( $rule ) && 0 !== strpos( $rule['id'], 'base-' ) ) {
						$rules[ $rule['id'] ] = $rule;
					}
				}
			}
		}
		return array_values( $rules );
	}

	/**
	 * Compile feed rules and keep them for a source. Rules that don't compile
	 * are left out and counted, and the rest still apply.
	 *
	 * @param string                         $source "free" or "pro".
	 * @param array<int,array<string,mixed>> $rules  Verified feed rules of kind "firewall".
	 * @return int How many rules were refused.
	 */
	public static function save_source( string $source, array $rules ): int {
		if ( ! in_array( $source, self::SOURCES, true ) ) {
			return count( $rules );
		}
		$compiled = array();
		foreach ( $rules as $rule ) {
			$one = is_array( $rule ) ? Rule::compile( $rule, 'feed' ) : null;
			// Feed rules can't replace a base rule.
			if ( null !== $one && 0 !== strpos( $one['id'], 'base-' ) ) {
				$compiled[] = $one;
			}
		}
		$stored            = self::stored();
		$stored[ $source ] = $compiled;
		self::put( $stored );
		return count( $rules ) - count( $compiled );
	}

	/**
	 * Forget a source's rules.
	 *
	 * @param string $source Source.
	 */
	public static function clear_source( string $source ): void {
		$stored = self::stored();
		unset( $stored[ $source ] );
		self::put( $stored );
	}

	/**
	 * Rule ids the admin turned off.
	 *
	 * @return string[]
	 */
	public static function disabled(): array {
		return array_values( array_filter( (array) Settings::get( 'firewall_rules_off', array() ), 'is_string' ) );
	}

	/**
	 * Whether every feed rule is off: SWPH_DISABLE_REMOTE_RULES in
	 * wp-config.php, the recovery switch for a bad feed rule.
	 */
	public static function feeds_off(): bool {
		return defined( 'SWPH_DISABLE_REMOTE_RULES' ) && constant( 'SWPH_DISABLE_REMOTE_RULES' );
	}

	/**
	 * Whether a stored compiled rule still has the shape the engine needs. A
	 * damaged option must not break the site.
	 *
	 * @param mixed $rule Stored rule.
	 */
	private static function valid( $rule ): bool {
		return is_array( $rule ) && is_string( $rule['id'] ?? null ) && in_array( $rule['action'] ?? '', array( 'block', 'log' ), true )
			&& in_array( $rule['users'] ?? '', array( 'anon', 'all' ), true ) && is_array( $rule['methods'] ?? null ) && is_array( $rule['params'] ?? null )
			&& is_array( $rule['targets'] ?? null ) && is_array( $rule['transforms'] ?? null ) && array_key_exists( 'path', $rule ) && array_key_exists( 'regex', $rule )
			&& isset( $rule['log_until'] );
	}

	/**
	 * The stored option.
	 *
	 * @return array<string,mixed>
	 */
	private static function stored(): array {
		$stored = get_site_option( self::OPTION, array() );
		return is_array( $stored ) ? $stored : array();
	}

	/**
	 * Save the option.
	 *
	 * @param array<string,mixed> $value Value.
	 */
	private static function put( array $value ): void {
		update_site_option( self::OPTION, $value );
	}
}
