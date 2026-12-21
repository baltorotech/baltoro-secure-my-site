<?php
/**
 * The parts of a request the firewall looks at.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

// No direct-access guard: this file only declares a class, and extended
// protection loads it before WordPress, when ABSPATH is not defined yet.

/**
 * Takes one copy of the request as PHP received it, before WordPress adds
 * slashes to it, so the firewall sees what an attacker sent.
 *
 * Values are flattened, so user[email] => "x" becomes one entry. Top-level
 * password fields (pwd, pass1, password, account_password and the like) are
 * left out: a strong password can look like an attack, and the firewall has
 * no reason to read one. Nested values are always read.
 *
 * Needs no WordPress functions.
 */
final class Snapshot {

	/**
	 * Largest JSON body read, in bytes. Bigger JSON bodies are still blocked
	 * if their query string or cookies match, but their body is not read.
	 */
	const MAX_JSON = 1048576;

	/**
	 * Most values taken from one part of the request. PHP's own
	 * max_input_vars (1000 by default) is usually lower.
	 */
	const MAX_VALUES = 5000;

	/**
	 * Build the snapshot.
	 *
	 * @param array<string,mixed> $server  $_SERVER.
	 * @param array<string,mixed> $get     $_GET.
	 * @param array<string,mixed> $post    $_POST.
	 * @param array<string,mixed> $cookies $_COOKIE.
	 * @param string|null         $input   Raw body for JSON requests, or null to read php://input.
	 * @return array<string,mixed>
	 */
	public static function build( array $server, array $get, array $post, array $cookies, ?string $input = null ): array {
		$uri   = is_string( $server['REQUEST_URI'] ?? null ) ? $server['REQUEST_URI'] : '/';
		$query = strpos( $uri, '?' );
		$path  = rawurldecode( false === $query ? $uri : substr( $uri, 0, $query ) );

		$body = self::flatten( $post );
		$type = is_string( $server['CONTENT_TYPE'] ?? null ) ? strtolower( $server['CONTENT_TYPE'] ) : '';
		if ( array() === $post && false !== strpos( $type, 'json' ) && (int) ( $server['CONTENT_LENGTH'] ?? 0 ) <= self::MAX_JSON ) {
			if ( null === $input ) {
				$input = (string) file_get_contents( 'php://input', false, null, 0, self::MAX_JSON ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads the request body, not a file.
			}
			$json = json_decode( $input, true );
			if ( is_array( $json ) ) {
				$body = self::flatten( $json );
			} elseif ( '' !== $input ) {
				$body = array( '' => $input );
			}
		}

		$creds = self::credentials( $server, $get );
		$auth  = $creds;
		foreach ( array_keys( $cookies ) as $name ) {
			if ( 0 === strpos( (string) $name, 'wordpress_logged_in_' ) ) {
				$auth = true;
			}
		}

		return array(
			'method'  => is_string( $server['REQUEST_METHOD'] ?? null ) ? strtoupper( $server['REQUEST_METHOD'] ) : 'GET',
			'path'    => $path,
			'uri'     => $uri,
			'query'   => self::flatten( $get ),
			'body'    => $body,
			'cookies' => self::flatten( $cookies ),
			'ua'      => is_string( $server['HTTP_USER_AGENT'] ?? null ) ? $server['HTTP_USER_AGENT'] : '',
			'referer' => is_string( $server['HTTP_REFERER'] ?? null ) ? $server['HTTP_REFERER'] : '',
			// Sent with a login cookie or credentials: WordPress decides later who it is.
			'auth'    => $auth,
			// Credentials other than a cookie, which WordPress checks only once it serves the REST API.
			'creds'   => $creds,
		);
	}

	/**
	 * Whether the request carries credentials other than a login cookie: an
	 * Authorization header (Basic, Bearer, application passwords) or
	 * WooCommerce REST API keys in the query string.
	 *
	 * @param array<string,mixed> $server $_SERVER.
	 * @param array<string,mixed> $get    $_GET.
	 */
	public static function credentials( array $server, array $get ): bool {
		return isset( $server['PHP_AUTH_USER'] ) || isset( $server['HTTP_AUTHORIZATION'] ) || isset( $server['REDIRECT_HTTP_AUTHORIZATION'] ) || isset( $get['consumer_key'] );
	}

	/**
	 * Flatten nested values into name => string, leaving out password fields.
	 *
	 * @param array<mixed,mixed>   $values Values.
	 * @param string               $prefix Name of the parent.
	 * @param array<string,string> $out  Collected values.
	 * @return array<string,string>
	 */
	public static function flatten( array $values, string $prefix = '', array &$out = array() ): array {
		foreach ( $values as $key => $value ) {
			if ( count( $out ) >= self::MAX_VALUES ) {
				break;
			}
			$name = '' === $prefix ? (string) $key : $prefix . '[' . $key . ']';
			// Only top-level password fields are left out. Nested values are
			// always read, so a password-like name can't hide anything.
			if ( is_array( $value ) ) {
				self::flatten( $value, $name, $out );
			} elseif ( is_scalar( $value ) && ! ( '' === $prefix && self::secret( (string) $key ) ) ) {
				$out[ $name ] = (string) $value;
			}
		}
		return $out;
	}

	/**
	 * Whether a field holds a password, which the firewall never reads.
	 *
	 * @param string $name Field name.
	 */
	public static function secret( string $name ): bool {
		return (bool) preg_match( '/^(?:pwd|pass[12]?|user_pass|post_password|(?:[a-z]+_)?pass(?:word|wd|phrase)(?:_?\d|_?current|_?confirm|_?new|_?again)?)$/i', $name );
	}
}
