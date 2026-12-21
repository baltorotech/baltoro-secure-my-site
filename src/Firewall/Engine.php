<?php
/**
 * Runs compiled rules against a request snapshot.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

// No direct-access guard: this file only declares a class, and extended
// protection loads it before WordPress, when ABSPATH is not defined yet.

/**
 * The matcher. It has no side effects and needs no WordPress functions, so
 * it runs the same inside WordPress and before it loads, and the unit tests
 * drive it directly. The Pro add-on runs its rules through this same class.
 */
final class Engine {

	/**
	 * Backtracking limit while rules run, so a crafted value can't make a
	 * pattern run for long. PHP's default is 1,000,000.
	 */
	const BACKTRACK_LIMIT = 100000;

	/**
	 * Check a request.
	 *
	 * @param array<string,mixed>            $request A Snapshot::build() result.
	 * @param array<int,array<string,mixed>> $rules   Compiled rules, in order.
	 * @param bool                           $untrusted Whether rules for untrusted visitors apply: not logged in, or logged in without the right to write posts.
	 * @param int                            $now     Unix time, for feed rules in their log-only week.
	 * @return array{block:array<string,string>|null,log:array<int,array<string,string>>,errors:string[]}
	 *         block: the first rule that blocks; log: rules that matched but only log.
	 */
	public static function check( array $request, array $rules, bool $untrusted, int $now ): array {
		$result = array(
			'block'  => null,
			'log'    => array(),
			'errors' => array(),
		);

		$limit = ini_get( 'pcre.backtrack_limit' );
		ini_set( 'pcre.backtrack_limit', (string) self::BACKTRACK_LIMIT ); // phpcs:ignore WordPress.PHP.IniSet.Risky -- Restored below.
		$cache = array();

		foreach ( $rules as $rule ) {
			if ( 'anon' === $rule['users'] && ! $untrusted ) {
				continue;
			}
			$failed = false;
			$hit    = self::match( $rule, $request, $cache, $failed );
			if ( $failed ) {
				// A value hit a PCRE limit. That value was skipped; the others were still checked.
				$result['errors'][] = $rule['id'];
			}
			if ( null === $hit ) {
				continue;
			}
			$hit['rule'] = $rule['id'];
			if ( 'block' === $rule['action'] && ! Rule::learning( $rule, $now ) ) {
				$result['block'] = $hit;
				break;
			}
			$result['log'][] = $hit;
		}

		ini_set( 'pcre.backtrack_limit', (string) $limit ); // phpcs:ignore WordPress.PHP.IniSet.Risky -- Restoring the site's own value.
		return $result;
	}

	/**
	 * Whether one rule matches.
	 *
	 * @param array<string,mixed>  $rule    Compiled rule.
	 * @param array<string,mixed>  $request Snapshot.
	 * @param array<string,string> $cache   Transformed values, shared between rules.
	 * @param bool                 $failed  Set when a pattern hit a PCRE limit.
	 * @return array{target:string,name:string}|null Where it matched, or null.
	 */
	private static function match( array $rule, array $request, array &$cache, bool &$failed ): ?array {
		if ( array() !== $rule['methods'] && ! in_array( $request['method'], $rule['methods'], true ) ) {
			return null;
		}
		if ( null !== $rule['path'] ) {
			$found = preg_match( $rule['path'], $request['path'] );
			if ( 1 !== $found ) {
				$failed = $failed || false === $found;
				return null;
			}
		}
		foreach ( $rule['params'] as $name => $regex ) {
			$value = $request['body'][ $name ] ?? $request['query'][ $name ] ?? null;
			if ( null === $value ) {
				return null;
			}
			$found = preg_match( $regex, $value );
			if ( 1 !== $found ) {
				$failed = $failed || false === $found;
				return null;
			}
		}
		if ( null === $rule['regex'] ) {
			// Conditions only, such as a method or a path.
			return array(
				'target' => 'request',
				'name'   => '',
			);
		}

		foreach ( $rule['targets'] as $target ) {
			foreach ( self::values( $target, $request ) as $name => $value ) {
				if ( '' === $value ) {
					continue;
				}
				$key = $rule['transforms'] ? implode( ',', $rule['transforms'] ) . "\0" . $value : '';
				if ( '' !== $key ) {
					if ( ! isset( $cache[ $key ] ) ) {
						$cache[ $key ] = self::transform( $value, $rule['transforms'] );
					}
					$value = $cache[ $key ];
				}
				$found = preg_match( $rule['regex'], $value );
				if ( false === $found ) {
					// Skip this value only, so padding one field can't switch the rule off.
					$failed = true;
					continue;
				}
				if ( 1 === $found ) {
					return array(
						'target' => $target,
						'name'   => (string) $name,
					);
				}
			}
		}
		return null;
	}

	/**
	 * The values a target names.
	 *
	 * @param string              $target  Target.
	 * @param array<string,mixed> $request Snapshot.
	 * @return array<string,string>
	 */
	private static function values( string $target, array $request ): array {
		switch ( $target ) {
			case 'query':
			case 'body':
			case 'cookies':
				return $request[ $target ];
			case 'names':
				$names = array_merge( array_keys( $request['query'] ), array_keys( $request['body'] ) );
				return array_combine( $names, array_map( 'strval', $names ) ) ?: array(); // phpcs:ignore Universal.Operators.DisallowShortTernary.Found -- array_combine() of two empty arrays.
			case 'path':
			case 'uri':
			case 'ua':
			case 'referer':
				return array( '' => (string) $request[ $target ] );
		}
		// param:NAME.
		$name  = substr( $target, 6 );
		$value = $request['body'][ $name ] ?? $request['query'][ $name ] ?? null;
		return null === $value ? array() : array( $name => $value );
	}

	/**
	 * Apply a rule's transforms to a value.
	 *
	 * @param string   $value      Value.
	 * @param string[] $transforms Transforms, in order.
	 */
	public static function transform( string $value, array $transforms ): string {
		foreach ( $transforms as $transform ) {
			switch ( $transform ) {
				case 'urldecode':
					// PHP decoded once already; this catches double encoding.
					$value = false === strpos( $value, '%' ) ? $value : rawurldecode( $value );
					break;
				case 'entities':
					$value = html_entity_decode( $value, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
					break;
				case 'compress':
					$value = (string) preg_replace( '/\s+/', ' ', $value );
					break;
				case 'nocomments':
					$value = (string) preg_replace( '#/\*.*?\*/#s', ' ', $value );
					break;
				case 'lower':
					$value = strtolower( $value );
					break;
			}
		}
		return $value;
	}
}
