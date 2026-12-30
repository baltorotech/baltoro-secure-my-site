<?php
/**
 * Checks and compiles one firewall rule.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

// No direct-access guard: this file only declares a class, and extended
// protection loads it before WordPress, when ABSPATH is not defined yet.

/**
 * Turns a rule (built in, or the body of a signed feed rule) into the form
 * the engine runs, or refuses it. Rules are data only: patterns are compiled
 * with a fixed delimiter and a short list of allowed flags, so a rule can
 * never carry code or the /e modifier.
 *
 * A rule body looks like this (every field but one of pattern or where is
 * optional):
 *
 *     {
 *       "action": "block",               // or "log"
 *       "users": "anon",                 // visitors who are not logged in, and accounts
 *                                        // that can't write posts (subscribers, customers);
 *                                        // "all": everyone but administrators
 *       "where": {
 *         "methods": ["POST"],
 *         "path": "^/wp-admin/admin-ajax\\.php$",
 *         "params": { "action": "^some_plugin_save$" }
 *       },
 *       "targets": ["query", "body", "param:file"],
 *       "pattern": "\\.\\./",
 *       "flags": "i",
 *       "transforms": ["urldecode", "compress"]
 *     }
 *
 * This class needs no WordPress functions, so the firewall can run before
 * WordPress loads.
 */
final class Rule {

	/**
	 * Parts of a request a rule can look at. "limits" is "size" or "values"
	 * when the request was too big to read in full, "pairs" is each value in
	 * the link and body as name=value, "files" is the names of uploaded files
	 * and "filedata" the start and end of each. Versions before 1.2.1 refuse
	 * a feed rule that names any of these four.
	 */
	const TARGETS = array( 'query', 'body', 'cookies', 'names', 'path', 'uri', 'ua', 'referer', 'limits', 'pairs', 'files', 'filedata' );

	/**
	 * Changes made to a value before it is matched, in the order listed.
	 * "base64" adds what a value decodes to, and "slashes" turns runs of
	 * slashes and "/./" into one slash.
	 */
	const TRANSFORMS = array( 'urldecode', 'entities', 'compress', 'nocomments', 'runcomments', 'opencomments', 'lower', 'base64', 'slashes' );

	/**
	 * Request methods a rule can name.
	 */
	const METHODS = array( 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'TRACK', 'DEBUG', 'CONNECT' );

	/**
	 * Longest pattern accepted, in bytes.
	 */
	const MAX_PATTERN = 2000;

	/**
	 * Days a new feed rule only logs, unless its flaw is actively exploited.
	 * Built-in rules marked "watch" log for as long on each site.
	 */
	const LOG_DAYS = 7;

	/**
	 * Compile a rule, or return null when any field is wrong. A wrong rule is
	 * refused whole rather than run half-checked.
	 *
	 * @param array<string,mixed> $rule   Envelope: id, title, body, and for feed rules added and exploited.
	 * @param string              $source "base" or "feed".
	 * @return array<string,mixed>|null
	 */
	public static function compile( array $rule, string $source ): ?array {
		$id   = $rule['id'] ?? null;
		$body = $rule['body'] ?? null;
		if ( ! is_string( $id ) || ! preg_match( '/^[a-z0-9][a-z0-9-]{0,63}$/', $id ) || ! is_array( $body ) ) {
			return null;
		}

		$action = $body['action'] ?? 'block';
		$users  = $body['users'] ?? 'all';
		if ( ! in_array( $action, array( 'block', 'log' ), true ) || ! in_array( $users, array( 'anon', 'all' ), true ) ) {
			return null;
		}

		$where   = $body['where'] ?? array();
		$methods = $where['methods'] ?? array();
		if ( ! is_array( $where ) || ! is_array( $methods ) ) {
			return null;
		}
		foreach ( $methods as $method ) {
			if ( ! in_array( $method, self::METHODS, true ) ) {
				return null;
			}
		}

		$path = null;
		if ( isset( $where['path'] ) ) {
			$path = is_string( $where['path'] ) ? self::regex( $where['path'], 'i' ) : null;
			if ( null === $path ) {
				return null;
			}
		}

		$params = array();
		foreach ( (array) ( $where['params'] ?? array() ) as $name => $pattern ) {
			$compiled = is_string( $name ) && self::param_name( $name ) && is_string( $pattern ) ? self::regex( $pattern, 'i' ) : null;
			if ( null === $compiled ) {
				return null;
			}
			$params[ $name ] = $compiled;
		}

		$regex = null;
		if ( isset( $body['pattern'] ) ) {
			$flags = $body['flags'] ?? '';
			$regex = is_string( $body['pattern'] ) && is_string( $flags ) ? self::regex( $body['pattern'], $flags ) : null;
			if ( null === $regex ) {
				return null;
			}
		}

		$targets = $body['targets'] ?? array();
		if ( ! is_array( $targets ) || ( null === $regex ) !== ( array() === $targets ) ) {
			// A pattern needs somewhere to look, and targets need a pattern.
			return null;
		}
		foreach ( $targets as $target ) {
			if ( ! is_string( $target ) || ! ( in_array( $target, self::TARGETS, true ) || ( 0 === strpos( $target, 'param:' ) && self::param_name( substr( $target, 6 ) ) ) ) ) {
				return null;
			}
		}

		// A rule with nothing to match would block every request.
		if ( null === $regex && null === $path && array() === $params && array() === $methods ) {
			return null;
		}

		$transforms = $body['transforms'] ?? array();
		if ( ! is_array( $transforms ) || array_diff( $transforms, self::TRANSFORMS ) ) {
			return null;
		}

		$log_until = 0;
		if ( 'feed' === $source ) {
			$added = is_string( $rule['added'] ?? null ) ? strtotime( $rule['added'] . 'T00:00:00Z' ) : false;
			if ( false === $added || ! is_bool( $rule['exploited'] ?? null ) ) {
				return null;
			}
			$log_until = $rule['exploited'] ? 0 : $added + self::LOG_DAYS * 86400;
		}

		return array(
			'id'         => $id,
			'title'      => is_string( $rule['title'] ?? null ) ? substr( $rule['title'], 0, 200 ) : '',
			'source'     => $source,
			'action'     => $action,
			'users'      => $users,
			'methods'    => array_values( $methods ),
			'path'       => $path,
			'params'     => $params,
			'targets'    => array_values( $targets ),
			'regex'      => $regex,
			'transforms' => array_values( $transforms ),
			'log_until'  => $log_until,
		);
	}

	/**
	 * Build a PCRE from a rule pattern, or null when it is not allowed or does
	 * not compile. The delimiter is a backtick, which patterns may not use.
	 *
	 * @param string $pattern Pattern without delimiters.
	 * @param string $flags   Any of i, m, s, x, u.
	 */
	public static function regex( string $pattern, string $flags ): ?string {
		if ( '' === $pattern || strlen( $pattern ) > self::MAX_PATTERN || false !== strpos( $pattern, '`' ) || false !== strpos( $pattern, "\0" ) || ! preg_match( '/^[imsxu]{0,5}$/', $flags ) ) {
			return null;
		}
		$regex = '`' . $pattern . '`' . count_chars( $flags, 3 );
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A bad pattern returns false; the warning is not useful.
		return false === @preg_match( $regex, '' ) ? null : $regex;
	}

	/**
	 * Whether a request parameter name is one a rule may name: letters,
	 * digits, _ - . and brackets for nested names like user[email].
	 *
	 * @param string $name Parameter name.
	 */
	public static function param_name( string $name ): bool {
		return (bool) preg_match( '/^[A-Za-z0-9_.\-\[\]]{1,100}$/', $name );
	}

	/**
	 * Whether a feed rule is still in its log-only week.
	 *
	 * @param array<string,mixed> $rule A compiled rule.
	 * @param int                 $now  Unix time.
	 */
	public static function learning( array $rule, int $now ): bool {
		return (int) $rule['log_until'] > $now;
	}
}
