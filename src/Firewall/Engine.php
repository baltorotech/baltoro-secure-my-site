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
	 * Longest value the "pairs" target shows, in bytes: half from the start
	 * and half from the end. Rules that use it look for short settings.
	 */
	const MAX_PAIR = 2048;

	/**
	 * How much of the start and of the end the "base64" transform decodes,
	 * in letters. A multiple of four.
	 */
	const MAX_BASE64 = 65536;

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
			// The same name can be in the body and the link, and a plugin may
			// read either, so one match is enough.
			$matched = false;
			foreach ( self::named( $name, $request ) as $value ) {
				$found   = preg_match( $regex, $value );
				$failed  = $failed || false === $found;
				$matched = $matched || 1 === $found;
			}
			if ( ! $matched ) {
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
				// Decoding a link is as cheap as looking it up, and keeps memory down.
				$key = $rule['transforms'] && array( 'urldecode' ) !== $rule['transforms'] ? implode( ',', $rule['transforms'] ) . "\0" . $value : '';
				if ( '' !== $key ) {
					if ( ! isset( $cache[ $key ] ) ) {
						$cache[ $key ] = self::transform( $value, $rule['transforms'] );
					}
					$value = $cache[ $key ];
				} elseif ( $rule['transforms'] ) {
					$value = self::transform( $value, $rule['transforms'] );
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
	 * @return iterable<string,string> Name => value. A name can come twice.
	 */
	private static function values( string $target, array $request ): iterable {
		switch ( $target ) {
			case 'query':
			case 'body':
			case 'cookies':
			case 'files':
			case 'filedata':
				return $request[ $target ];
			case 'names':
				$names = array_merge( array_keys( $request['query'] ), array_keys( $request['body'] ) );
				return array_combine( $names, array_map( 'strval', $names ) ) ?: array(); // phpcs:ignore Universal.Operators.DisallowShortTernary.Found -- array_combine() of two empty arrays.
			case 'path':
			case 'uri':
			case 'ua':
			case 'referer':
			case 'limits':
				return array( '' => (string) $request[ $target ] );
		}
		if ( 'pairs' === $target ) {
			return self::pairs( $request );
		}
		// param:NAME.
		return self::named( substr( $target, 6 ), $request );
	}

	/**
	 * Every value in the link and the body as name=value, so a pattern can
	 * look at both.
	 *
	 * @param array<string,mixed> $request Snapshot.
	 * @return iterable<string,string>
	 */
	private static function pairs( array $request ): iterable {
		foreach ( array( 'query', 'body' ) as $part ) {
			foreach ( $request[ $part ] as $name => $value ) {
				if ( strlen( $value ) > self::MAX_PAIR ) {
					$value = substr( $value, 0, self::MAX_PAIR / 2 ) . substr( $value, -self::MAX_PAIR / 2 );
				}
				yield $name => $name . '=' . $value;
			}
		}
	}

	/**
	 * The values sent under one name, in the body and in the link.
	 *
	 * @param string              $name    Parameter name.
	 * @param array<string,mixed> $request Snapshot.
	 * @return iterable<string,string>
	 */
	private static function named( string $name, array $request ): iterable {
		foreach ( array( 'body', 'query' ) as $part ) {
			// Snapshot::flatten() adds "%" to a name that was used twice.
			for ( $key = $name; isset( $request[ $part ][ $key ] ); $key .= '%' ) {
				yield $name => $request[ $part ][ $key ];
			}
		}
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
					$value = self::replace( '/\s++/', ' ', $value );
					break;
				case 'nocomments':
					$value = self::uncomment( $value );
					break;
				case 'runcomments':
					$value = self::run_comments( $value );
					break;
				case 'opencomments':
					// Nothing when there is no such comment.
					$value = '' === self::run_comments( $value ) ? '' : self::uncomment( $value ) . "\n" . self::replace( '#/\*(?:m?!(?:\d{5,6})?)?|\*/#i', ' ', $value );
					break;
				case 'lower':
					$value = strtolower( $value );
					break;
				case 'slashes':
					$value = self::replace( '#[\\\\/]++(?:\.[\\\\/]++)*+#', '/', $value );
					break;
				case 'base64':
					$value .= self::decoded( $value );
					break;
			}
		}
		return $value;
	}

	/**
	 * Turn each comment into a space. Not a pattern, because a long comment
	 * would hit a PCRE limit.
	 *
	 * @param string $value Value.
	 */
	private static function uncomment( string $value ): string {
		$out  = '';
		$from = 0;
		while ( false !== ( $start = strpos( $value, '/*', $from ) ) && false !== ( $end = strpos( $value, '*/', $start + 2 ) ) ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition, Squiz.PHP.DisallowMultipleAssignments -- Reads as one step.
			$out .= substr( $value, $from, $start - $from ) . ' ';
			$from = $end + 2;
		}
		return $out . substr( $value, $from );
	}

	/**
	 * Only the part where MySQL or MariaDB runs what is inside comments: from
	 * the first one that starts with "/*!" or "/*M!" to the last end of a
	 * comment. Not one by one, because a comment or a text inside can hide
	 * where it really ends.
	 *
	 * @param string $value Value.
	 */
	private static function run_comments( string $value ): string {
		$starts = array_filter( array( strpos( $value, '/*!' ), stripos( $value, '/*m!' ) ), 'is_int' );
		if ( array() === $starts ) {
			return '';
		}
		$start = min( $starts ) + 3;
		$end   = strrpos( $value, '*/' );
		return false === $end || $end < $start ? substr( $value, $start ) : substr( $value, $start, $end - $start );
	}

	/**
	 * Replace, or leave the value as it is when the pattern hits a PCRE
	 * limit. An empty result would hide the value from the rules.
	 *
	 * @param string $pattern Pattern.
	 * @param string $with    Replacement.
	 * @param string $value   Value.
	 */
	private static function replace( string $pattern, string $with, string $value ): string {
		return preg_replace( $pattern, $with, $value ) ?? $value;
	}

	/**
	 * What a value decodes to as base64, once, after a line break. PHP skips
	 * characters that don't belong, so this does too. For a long value, only
	 * the start and the end are decoded.
	 *
	 * @param string $value Value.
	 */
	private static function decoded( string $value ): string {
		$out = '';
		// "-" and "_" are letters in links and skipped otherwise.
		foreach ( array_unique( array( strtr( $value, '-_', '+/' ), $value ) ) as $text ) {
			$text = (string) preg_replace( '#[^A-Za-z0-9+/]+#', '', $text );
			if ( strlen( $text ) < 12 ) {
				continue;
			}
			$parts = array( substr( $text, 0, self::MAX_BASE64 ) );
			if ( strlen( $text ) > self::MAX_BASE64 ) {
				// Where a group of four starts depends on what came before.
				$parts[] = substr( $text, 4 * intdiv( strlen( $text ) - self::MAX_BASE64, 4 ) );
			}
			foreach ( $parts as $part ) {
				// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Read to look for attacks, never run.
				$out .= "\n" . base64_decode( $part );
			}
		}
		return $out;
	}
}
