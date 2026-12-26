<?php
/**
 * Checks a signed rule feed.
 *
 * @package SWPH
 */

namespace SWPH\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * Verifies a feed file and returns its rules, or says why it was refused.
 *
 * A feed is one JSON file: {"format":1,"key":"k1","payload":"<base64>",
 * "sig":"<base64>"}. The signature covers PREFIX followed by the exact payload
 * bytes, and nothing in the payload is read until it verifies. This class
 * has no side effects. It makes exactly the same checks as the Pro add-on's
 * copy (SWPH\Pro\Rules\Feed), which a unit test holds them to.
 */
final class Feed {

	/**
	 * Signed before the payload so these keys can never sign anything else.
	 */
	const PREFIX = "bsms-rules-v1\n";

	/**
	 * Largest feed accepted, in bytes.
	 */
	const MAX_BYTES = 1048576;

	/**
	 * Newest issue time accepted, ahead of the site's clock.
	 */
	const MAX_FUTURE = DAY_IN_SECONDS;

	/**
	 * Check a feed.
	 *
	 * @param string               $raw     The file as downloaded.
	 * @param string               $channel "pro" or "free".
	 * @param array<string,string> $keys    Trusted key id => raw public key.
	 * @param array<string,mixed>  $state   Stored state: serials (key id => last serial) and revoked (key ids).
	 * @param int                  $now     Current Unix time.
	 * @param string[]             $rotation Production key ids, oldest first.
	 * @return array{ok:bool,code:string,key?:string,payload?:array<string,mixed>,revoke?:string[]}
	 */
	public static function verify( string $raw, string $channel, array $keys, array $state, int $now, array $rotation = array() ): array {
		if ( strlen( $raw ) > self::MAX_BYTES ) {
			return self::fail( 'too_big' );
		}
		$envelope = json_decode( $raw, true, 2 );
		if ( ! is_array( $envelope ) || 1 !== ( $envelope['format'] ?? null )
			|| ! is_string( $envelope['key'] ?? null ) || ! is_string( $envelope['payload'] ?? null ) || ! is_string( $envelope['sig'] ?? null ) ) {
			return self::fail( 'bad_envelope' );
		}

		$key = $envelope['key'];
		if ( ! isset( $keys[ $key ] ) ) {
			return self::fail( 'unknown_key' );
		}
		if ( in_array( $key, (array) ( $state['revoked'] ?? array() ), true ) ) {
			return self::fail( 'revoked_key' );
		}

		// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Signed data, not code.
		$payload = base64_decode( $envelope['payload'], true );
		$sig     = base64_decode( $envelope['sig'], true );
		// phpcs:enable
		if ( false === $payload || false === $sig || 64 !== strlen( $sig ) ) {
			return self::fail( 'bad_envelope' );
		}
		try {
			$good = sodium_crypto_sign_verify_detached( $sig, self::PREFIX . $payload, $keys[ $key ] );
		} catch ( \Throwable $e ) {
			$good = false;
		}
		if ( ! $good ) {
			return self::fail( 'bad_signature' );
		}

		// Signed by us from here on, but still checked: a bug in the build
		// must not break sites.
		$data = json_decode( $payload, true );
		if ( ! is_array( $data ) || 1 !== ( $data['format'] ?? null ) || ! isset( $data['rules'] ) || ! is_array( $data['rules'] ) ) {
			return self::fail( 'bad_payload' );
		}
		if ( ( $data['channel'] ?? '' ) !== $channel ) {
			return self::fail( 'wrong_channel' );
		}
		$issued  = self::time( $data['issued_at'] ?? null );
		$expires = self::time( $data['expires_at'] ?? null );
		$serial  = $data['serial'] ?? null;
		if ( null === $issued || null === $expires || ! is_int( $serial ) || $serial !== $issued ) {
			return self::fail( 'bad_payload' );
		}
		if ( $issued > $now + self::MAX_FUTURE ) {
			return self::fail( 'from_future' );
		}
		if ( $expires <= $now ) {
			return self::fail( 'expired' );
		}
		$last = (int) ( ( $state['serials'] ?? array() )[ $key ] ?? 0 );
		// The feed a site already has is not a failure: most checks find it.
		if ( $serial < $last ) {
			return self::fail( 'rollback' );
		}

		$seen = array();
		foreach ( $data['rules'] as $rule ) {
			if ( ! is_array( $rule ) || ! is_string( $rule['id'] ?? null ) || '' === $rule['id'] || ! is_string( $rule['kind'] ?? null ) ) {
				return self::fail( 'bad_payload' );
			}
			if ( isset( $seen[ $rule['id'] ] ) ) {
				return self::fail( 'duplicate_id' );
			}
			$seen[ $rule['id'] ] = true;
		}

		// Accepting a newer production key retires every older one.
		$revoke = array();
		$pos    = array_search( $key, $rotation, true );
		if ( false !== $pos ) {
			$revoke = array_slice( $rotation, 0, (int) $pos );
		}

		return array(
			'ok'      => true,
			'code'    => 'ok',
			'key'     => $key,
			'payload' => $data,
			'revoke'  => $revoke,
		);
	}

	/**
	 * Parse a UTC time written as 2027-01-15T08:00:00Z.
	 *
	 * @param mixed $value The value from the payload.
	 */
	private static function time( $value ): ?int {
		if ( ! is_string( $value ) ) {
			return null;
		}
		$date = \DateTimeImmutable::createFromFormat( '!Y-m-d\TH:i:s\Z', $value, new \DateTimeZone( 'UTC' ) );
		return ( $date && $date->format( 'Y-m-d\TH:i:s\Z' ) === $value ) ? $date->getTimestamp() : null;
	}

	/**
	 * A refusal.
	 *
	 * @param string $code Why.
	 * @return array{ok:bool,code:string}
	 */
	private static function fail( string $code ): array {
		return array(
			'ok'   => false,
			'code' => $code,
		);
	}
}
