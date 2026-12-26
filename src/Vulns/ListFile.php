<?php
/**
 * Checks the signed list of known plugin and theme flaws.
 *
 * @package SWPH
 */

namespace SWPH\Vulns;

defined( 'ABSPATH' ) || exit;

/**
 * The file is {"format":1,"key":"k1","payload":"<base64>","sig":"<base64>"},
 * like a rule feed (Rules\Feed), with two differences: the payload is gzipped
 * JSON, because the list covers every known flaw, and the signature covers a
 * different prefix, so a rule feed can never pass as a list or the other way
 * round. Nothing is unpacked or read until the signature is right.
 */
final class ListFile {

	const PREFIX = "bsms-vulns-v1\n";

	/**
	 * Largest file, and largest list once unpacked, in bytes.
	 */
	const MAX_BYTES    = 3145728;
	const MAX_UNPACKED = 12582912;

	/**
	 * Newest issue time accepted, ahead of the site's clock.
	 */
	const MAX_FUTURE = DAY_IN_SECONDS;

	/**
	 * Check a list.
	 *
	 * @param string               $raw      The file as downloaded.
	 * @param array<string,string> $keys     Trusted key id => raw public key.
	 * @param array<string,mixed>  $state    Stored state: serials (key id => last serial) and revoked (key ids).
	 * @param int                  $now      Current Unix time.
	 * @param string[]             $rotation Production key ids, oldest first.
	 * @return array{ok:bool,code:string,key?:string,payload?:array<string,mixed>,revoke?:string[]}
	 */
	public static function verify( string $raw, array $keys, array $state, int $now, array $rotation = array() ): array {
		if ( strlen( $raw ) > self::MAX_BYTES ) {
			return self::fail( 'too_big' );
		}
		// Not trusted yet: with depth 2, nested arrays can't use up the memory.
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
		$packed = base64_decode( $envelope['payload'], true );
		$sig    = base64_decode( $envelope['sig'], true );
		// phpcs:enable
		if ( false === $packed || false === $sig || 64 !== strlen( $sig ) ) {
			return self::fail( 'bad_envelope' );
		}
		try {
			$good = sodium_crypto_sign_verify_detached( $sig, self::PREFIX . $packed, $keys[ $key ] );
		} catch ( \Throwable $e ) {
			$good = false;
		}
		if ( ! $good ) {
			return self::fail( 'bad_signature' );
		}

		// Signed by us from here on, but still checked: a bug in the build must
		// not break sites.
		if ( ! function_exists( 'gzdecode' ) ) {
			return self::fail( 'no_zlib' );
		}
		$json = @gzdecode( $packed, self::MAX_UNPACKED ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Warns when the data is longer than allowed.
		$data = is_string( $json ) ? json_decode( $json, true, 8 ) : null;
		if ( ! is_array( $data ) || 1 !== ( $data['format'] ?? null ) || ! is_array( $data['plugins'] ?? null ) || ! is_array( $data['themes'] ?? null ) ) {
			return self::fail( 'bad_payload' );
		}
		$issued  = $data['issued_at'] ?? null;
		$expires = $data['expires_at'] ?? null;
		if ( ! is_int( $issued ) || ! is_int( $expires ) ) {
			return self::fail( 'bad_payload' );
		}
		if ( $issued > $now + self::MAX_FUTURE ) {
			return self::fail( 'from_future' );
		}
		if ( $expires <= $now ) {
			return self::fail( 'expired' );
		}
		// The same list again is fine: a new plugin has to be looked up in it.
		if ( $issued < (int) ( ( $state['serials'] ?? array() )[ $key ] ?? 0 ) ) {
			return self::fail( 'rollback' );
		}

		// Accepting a newer production key retires every older one.
		$pos = array_search( $key, $rotation, true );
		return array(
			'ok'      => true,
			'code'    => 'ok',
			'key'     => $key,
			'payload' => $data,
			'revoke'  => false === $pos ? array() : array_slice( $rotation, 0, (int) $pos ),
		);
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
