<?php
/**
 * Signed requests to BaltoroTech's Connect service.
 *
 * @package SWPH
 */

namespace SWPH\Connect;

defined( 'ABSPATH' ) || exit;

/**
 * Talks to connect.baltorotech.com (and the rules host) with the site's key.
 *
 * - Every request goes through wp_safe_remote_request with TLS checks on and
 *   no redirects, and carries this plugin's own User-Agent, never WordPress's
 *   default, which includes the site address.
 * - Nothing is sent unless Account::is_connected(), except the one unsigned
 *   connect() call made when the admin presses Allow & Continue.
 * - The key, codes and signatures are never logged or kept anywhere else.
 */
final class Client {

	/**
	 * The Connect service. Fixed in code, with no filter.
	 */
	const BASE = 'https://connect.baltorotech.com';

	/**
	 * The only other base a request may use.
	 */
	const RULES = 'https://rules.baltorotech.com';

	/**
	 * Largest reply decoded here, in bytes. Files from the rules host are
	 * bigger, and are only decoded by the code that checks their signature.
	 */
	const MAX_ANSWER = 65536;

	/**
	 * Largest reply read, in bytes, unless the caller allows more. Fits the rules feed (1 MB).
	 */
	const MAX_BYTES = 1048577;

	/**
	 * Send a signed request.
	 *
	 * @param string     $method   GET or POST.
	 * @param string     $path     Path and query, starting with "/".
	 * @param array|null $body     JSON body, or null for none.
	 * @param int        $timeout  Seconds.
	 * @param bool       $blocking Whether to wait for the reply.
	 * @param string     $base     self::BASE or self::RULES.
	 * @param int        $max      Largest reply read, in bytes.
	 * @return array{status:int,body:array,raw:string} Status 0 when nothing came back.
	 */
	public static function request( string $method, string $path, ?array $body = null, int $timeout = 10, bool $blocking = true, string $base = self::BASE, int $max = self::MAX_BYTES ): array {
		$none   = array(
			'status' => 0,
			'body'   => array(),
			'raw'    => '',
		);
		$method = strtoupper( $method );
		if ( ! Account::is_connected() || ! in_array( $base, array( self::BASE, self::RULES ), true ) || 0 !== strpos( $path, '/' ) || ! in_array( $method, array( 'GET', 'POST' ), true ) ) {
			return $none;
		}
		$account = Account::get();
		$payload = null === $body ? '' : (string) wp_json_encode( $body );
		$ts      = (string) time();
		$host    = (string) wp_parse_url( $base, PHP_URL_HOST );

		$headers = array(
			'Accept'       => 'application/json',
			'Content-Type' => 'application/json',
			'X-Site-Id'    => (string) $account['site_id'],
			'X-Timestamp'  => $ts,
			'X-Signature'  => self::sign( (string) $account['secret'], (string) $account['site_id'], $method, $host, $path, $ts, $payload ),
		);
		$result  = self::send( $method, $base . $path, $payload, $headers, $timeout, $blocking, $max );

		// A refused key means the site was removed on our side or the key was
		// replaced. Stop calling until the admin reconnects; nothing else changes.
		// A clock error is the site's clock, and a replay is the same request
		// sent twice in one second (cron and a button): neither is the key.
		if ( 401 === $result['status'] && ! in_array( $result['body']['error'] ?? '', array( 'clock', 'replay' ), true ) ) {
			Account::save( array( 'state' => 'reconnect' ) );
		}
		return $result;
	}

	/**
	 * The one unsigned call: ask for a key after the admin pressed Allow &
	 * Continue. Stores nothing unless the reply is well formed.
	 *
	 * @param array<string,mixed> $payload What the opt-in screen lists.
	 * @return array{site_id:string,secret:string}|null The new key, or null.
	 */
	public static function connect( array $payload ): ?array {
		if ( Account::disabled() ) {
			return null;
		}
		$headers = array(
			'Accept'       => 'application/json',
			'Content-Type' => 'application/json',
		);
		$result  = self::send( 'POST', self::BASE . '/v1/connect', (string) wp_json_encode( $payload ), $headers, 15, true );
		if ( ! in_array( $result['status'], array( 200, 201 ), true ) ) {
			return null;
		}
		return self::key_from( $result['body'] );
	}

	/**
	 * The key in a /v1/connect reply, or null if it is not exactly what the
	 * Worker makes.
	 *
	 * @param array<string,mixed> $body Decoded reply.
	 * @return array{site_id:string,secret:string}|null
	 */
	public static function key_from( array $body ): ?array {
		$site_id = $body['site_id'] ?? null;
		$secret  = $body['secret'] ?? null;
		if ( ! is_string( $site_id ) || ! is_string( $secret ) || ! Account::valid_site_id( $site_id ) || ! Account::valid_secret( $secret ) ) {
			return null;
		}
		return array(
			'site_id' => $site_id,
			'secret'  => $secret,
		);
	}

	/**
	 * The request signature: hex HMAC-SHA256, keyed with the decoded secret, of
	 * "v1\n{site_id}\n{METHOD}\n{host}\n{path?query}\n{ts}\n{sha256hex(body)}".
	 *
	 * @param string $secret     Base64 key, 32 bytes decoded.
	 * @param string $site_id    Site ID.
	 * @param string $method     HTTP method.
	 * @param string $host       Host name.
	 * @param string $path_query Path and query.
	 * @param string $ts         Unix time.
	 * @param string $body       Body as sent ('' for none).
	 */
	public static function sign( string $secret, string $site_id, string $method, string $host, string $path_query, string $ts, string $body ): string {
		$key     = (string) base64_decode( $secret, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- The key arrives base64 encoded.
		$message = implode( "\n", array( 'v1', $site_id, strtoupper( $method ), strtolower( $host ), $path_query, $ts, hash( 'sha256', $body ) ) );
		return hash_hmac( 'sha256', $message, $key );
	}

	/**
	 * This plugin's User-Agent.
	 */
	public static function user_agent(): string {
		return 'BaltoroSecureMySite/' . ( defined( 'SWPH_VERSION' ) ? SWPH_VERSION : '0' );
	}

	/**
	 * Send and read the reply. Never throws.
	 *
	 * @param string               $method   Method.
	 * @param string               $url      Address.
	 * @param string               $payload  Body.
	 * @param array<string,string> $headers  Headers.
	 * @param int                  $timeout  Seconds.
	 * @param bool                 $blocking Whether to wait.
	 * @param int                  $max      Largest reply read, in bytes.
	 * @return array{status:int,body:array,raw:string}
	 */
	private static function send( string $method, string $url, string $payload, array $headers, int $timeout, bool $blocking, int $max = self::MAX_BYTES ): array {
		$args = array(
			'method'              => $method,
			'timeout'             => max( 1, $timeout ),
			'redirection'         => 0,
			'sslverify'           => true,
			'blocking'            => $blocking,
			'limit_response_size' => $max,
			'user-agent'          => self::user_agent(),
			'headers'             => $headers,
		);
		if ( 'GET' !== $method ) {
			$args['body'] = $payload;
		}
		try {
			$response = wp_safe_remote_request( $url, $args );
		} catch ( \Throwable $e ) {
			$response = null;
		}
		if ( ! is_array( $response ) ) {
			return array(
				'status' => 0,
				'body'   => array(),
				'raw'    => '',
			);
		}
		$raw  = (string) wp_remote_retrieve_body( $response );
		$data = '' === $raw || strlen( $raw ) > self::MAX_ANSWER ? null : json_decode( $raw, true );
		return array(
			'status' => (int) wp_remote_retrieve_response_code( $response ),
			'body'   => is_array( $data ) ? $data : array(),
			'raw'    => $raw,
		);
	}
}
