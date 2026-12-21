<?php
/**
 * VAPID keys and signed tokens for Web Push.
 *
 * @package SWPH
 */

namespace SWPH\Push;

defined( 'ABSPATH' ) || exit;

/**
 * The site's own VAPID key pair, made on first use. The private key stays in
 * a network option that is not autoloaded and is never logged or shown.
 */
final class Vapid {

	/**
	 * Network option holding array( 'private' => PEM, 'public' => base64url point ).
	 */
	const OPTION = 'swph_push_vapid';

	/**
	 * Who to contact about this sender, as push services ask.
	 */
	const SUBJECT = 'https://baltorotech.com';

	/**
	 * Token lifetime. Push services refuse tokens valid for more than 24 hours.
	 */
	const LIFETIME = 12 * HOUR_IN_SECONDS;

	/**
	 * The key pair, made and saved on first use. Empty array if openssl can't make one.
	 *
	 * @return array{private:string,public:string}|array{}
	 */
	public static function keys(): array {
		$stored = self::read();
		if ( null !== $stored ) {
			return $stored;
		}
		$pem = Crypto::new_private_key();
		$key = '' === $pem ? false : openssl_pkey_get_private( $pem );
		if ( false === $key ) {
			return array();
		}
		$point = Crypto::point_of( $key );
		if ( '' === $point ) {
			return array();
		}
		$pair = array(
			'private' => $pem,
			'public'  => Crypto::b64url_encode( $point ),
		);
		// add_* refuses to overwrite, so when two requests race, both end up
		// with the pair that was saved first.
		if ( is_multisite() ) {
			add_site_option( self::OPTION, $pair );
		} else {
			add_option( self::OPTION, $pair, '', false );
		}
		$stored = self::read();
		return null === $stored ? $pair : $stored;
	}

	/**
	 * The public key as base64url, for applicationServerKey. '' when unavailable.
	 */
	public static function public_key(): string {
		$keys = self::keys();
		return $keys['public'] ?? '';
	}

	/**
	 * The Authorization header value for one push endpoint, or '' on failure.
	 *
	 * @param string $endpoint Push endpoint URL.
	 * @param int    $now      Unix time.
	 */
	public static function authorization( string $endpoint, int $now ): string {
		$keys = self::keys();
		if ( array() === $keys ) {
			return '';
		}
		$token = self::token( $endpoint, $keys['private'], $now );
		return '' === $token ? '' : 'vapid t=' . $token . ', k=' . $keys['public'];
	}

	/**
	 * A signed ES256 JWT for the endpoint's origin.
	 *
	 * @param string $endpoint    Push endpoint URL.
	 * @param string $private_pem Private key PEM.
	 * @param int    $now         Unix time.
	 */
	public static function token( string $endpoint, string $private_pem, int $now ): string {
		$parts = wp_parse_url( $endpoint );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return '';
		}
		$header  = Crypto::b64url_encode(
			(string) wp_json_encode(
				array(
					'typ' => 'JWT',
					'alg' => 'ES256',
				)
			)
		);
		$claims  = Crypto::b64url_encode(
			(string) wp_json_encode(
				array(
					'aud' => strtolower( $parts['scheme'] . '://' . $parts['host'] ),
					'exp' => $now + self::LIFETIME,
					'sub' => self::SUBJECT,
				),
				JSON_UNESCAPED_SLASHES
			)
		);
		$key     = openssl_pkey_get_private( $private_pem );
		$der     = '';
		$message = $header . '.' . $claims;
		if ( false === $key || ! openssl_sign( $message, $der, $key, OPENSSL_ALGO_SHA256 ) ) {
			return '';
		}
		$raw = Crypto::der_to_raw( $der );
		return null === $raw ? '' : $message . '.' . Crypto::b64url_encode( $raw );
	}

	/**
	 * The stored pair, or null if none is saved or it is damaged.
	 *
	 * @return array{private:string,public:string}|null
	 */
	private static function read(): ?array {
		$stored = is_multisite() ? get_site_option( self::OPTION, array() ) : get_option( self::OPTION, array() );
		if ( ! is_array( $stored ) || empty( $stored['private'] ) || empty( $stored['public'] ) ) {
			return null;
		}
		return array(
			'private' => (string) $stored['private'],
			'public'  => (string) $stored['public'],
		);
	}
}
