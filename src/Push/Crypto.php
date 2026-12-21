<?php
/**
 * Web Push message encryption (RFC 8291 with RFC 8188 aes128gcm).
 *
 * @package SWPH
 */

namespace SWPH\Push;

defined( 'ABSPATH' ) || exit;

/**
 * Encrypts push payloads and handles P-256 key formats, with nothing beyond
 * the openssl and hash extensions, so it runs on PHP 7.4.
 */
final class Crypto {

	/**
	 * DER prefix of a P-256 SubjectPublicKeyInfo, before the 65-byte point.
	 */
	const SPKI_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d030107034200';

	/**
	 * Record size written in the aes128gcm header.
	 */
	const RECORD_SIZE = 4096;

	/**
	 * Base64url without padding.
	 *
	 * @param string $bytes Raw bytes.
	 */
	public static function b64url_encode( string $bytes ): string {
		return rtrim( strtr( base64_encode( $bytes ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary encoding for the Web Push protocol.
	}

	/**
	 * Decode base64url (padding optional). Null when the text isn't valid.
	 *
	 * @param string $text Encoded text.
	 */
	public static function b64url_decode( string $text ): ?string {
		if ( '' === $text || ! preg_match( '/^[A-Za-z0-9_-]+={0,2}$/', $text ) ) {
			return null;
		}
		$text  = rtrim( $text, '=' );
		$bytes = base64_decode( strtr( $text, '-_', '+/' ) . str_repeat( '=', ( 4 - strlen( $text ) % 4 ) % 4 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Binary encoding for the Web Push protocol.
		return false === $bytes ? null : $bytes;
	}

	/**
	 * Whether bytes are an uncompressed point that openssl accepts as a P-256 public key.
	 *
	 * @param string $point Raw point.
	 */
	public static function valid_point( string $point ): bool {
		return 65 === strlen( $point ) && "\x04" === $point[0] && false !== self::public_key( $point );
	}

	/**
	 * Openssl public key from an uncompressed point, or false.
	 *
	 * @param string $point Raw 65-byte point.
	 * @return \OpenSSLAsymmetricKey|resource|false
	 */
	public static function public_key( string $point ) {
		if ( 65 !== strlen( $point ) ) {
			return false;
		}
		$der = hex2bin( self::SPKI_PREFIX ) . $point;
		return openssl_pkey_get_public( self::pem( $der, 'PUBLIC KEY' ) );
	}

	/**
	 * PEM of a P-256 private key from its raw scalar and public point (SEC1).
	 *
	 * @param string $scalar Raw 32-byte private key.
	 * @param string $point  Raw 65-byte public key.
	 */
	public static function private_key_pem( string $scalar, string $point ): string {
		$der = hex2bin( '307702010104' ) . "\x20" . $scalar
			. hex2bin( 'a00a06082a8648ce3d030107' )
			. hex2bin( 'a144034200' ) . $point;
		return self::pem( $der, 'EC PRIVATE KEY' );
	}

	/**
	 * A new P-256 key pair as PEM, or '' when openssl can't make one.
	 */
	public static function new_private_key(): string {
		$key = openssl_pkey_new(
			array(
				'private_key_type' => OPENSSL_KEYTYPE_EC,
				'curve_name'       => 'prime256v1',
			)
		);
		if ( false === $key || ! openssl_pkey_export( $key, $pem ) ) {
			return '';
		}
		return (string) $pem;
	}

	/**
	 * The uncompressed public point of a key, or '' if it isn't P-256.
	 *
	 * @param \OpenSSLAsymmetricKey|resource $key Key.
	 */
	public static function point_of( $key ): string {
		$details = openssl_pkey_get_details( $key );
		if ( ! is_array( $details ) || ! isset( $details['ec']['x'], $details['ec']['y'] ) || 'prime256v1' !== ( $details['ec']['curve_name'] ?? '' ) ) {
			return '';
		}
		return "\x04" . str_pad( $details['ec']['x'], 32, "\0", STR_PAD_LEFT ) . str_pad( $details['ec']['y'], 32, "\0", STR_PAD_LEFT );
	}

	/**
	 * Encrypt a payload for one subscription.
	 *
	 * The sender key and salt are normally new for every message; tests pass
	 * fixed ones to check against the RFC 8291 example.
	 *
	 * @param string      $plaintext  Payload.
	 * @param string      $ua_public  Browser's raw p256dh point.
	 * @param string      $auth       Browser's raw 16-byte auth secret.
	 * @param string|null $sender_pem Sender private key PEM, or null for a new one.
	 * @param string|null $salt       16-byte salt, or null for a random one.
	 * @return string|null The request body, or null when encryption failed.
	 */
	public static function encrypt( string $plaintext, string $ua_public, string $auth, ?string $sender_pem = null, ?string $salt = null ): ?string {
		$peer = self::public_key( $ua_public );
		if ( false === $peer || 16 !== strlen( $auth ) ) {
			return null;
		}
		$sender = openssl_pkey_get_private( null === $sender_pem ? self::new_private_key() : $sender_pem );
		if ( false === $sender ) {
			return null;
		}
		$as_public = self::point_of( $sender );
		$secret    = openssl_pkey_derive( $peer, $sender, 32 );
		if ( '' === $as_public || false === $secret || 32 !== strlen( $secret ) ) {
			return null;
		}
		$salt = null === $salt ? random_bytes( 16 ) : $salt;

		$ikm   = hash_hkdf( 'sha256', $secret, 32, "WebPush: info\0" . $ua_public . $as_public, $auth );
		$cek   = hash_hkdf( 'sha256', $ikm, 16, "Content-Encoding: aes128gcm\0", $salt );
		$nonce = hash_hkdf( 'sha256', $ikm, 12, "Content-Encoding: nonce\0", $salt );

		// One record: the payload, then the 0x02 delimiter that marks the last record.
		$tag        = '';
		$ciphertext = openssl_encrypt( $plaintext . "\x02", 'aes-128-gcm', $cek, OPENSSL_RAW_DATA, $nonce, $tag, '', 16 );
		if ( false === $ciphertext ) {
			return null;
		}
		return $salt . pack( 'N', self::RECORD_SIZE ) . chr( strlen( $as_public ) ) . $as_public . $ciphertext . $tag;
	}

	/**
	 * Convert a DER ECDSA signature to the raw 64-byte r||s form JWS uses.
	 *
	 * @param string $der DER signature.
	 * @return string|null Null when the DER is malformed.
	 */
	public static function der_to_raw( string $der ): ?string {
		$offset = 0;
		if ( strlen( $der ) < 8 || "\x30" !== $der[ $offset++ ] ) {
			return null;
		}
		$length = ord( $der[ $offset++ ] );
		if ( $length & 0x80 ) {
			$offset += $length & 0x7f;
		}
		$raw = '';
		for ( $part = 0; $part < 2; $part++ ) {
			if ( ! isset( $der[ $offset + 1 ] ) || "\x02" !== $der[ $offset ] ) {
				return null;
			}
			$size   = ord( $der[ $offset + 1 ] );
			$int    = substr( $der, $offset + 2, $size );
			$offset = $offset + 2 + $size;
			$int    = ltrim( $int, "\0" );
			if ( strlen( $int ) > 32 ) {
				return null;
			}
			$raw .= str_pad( $int, 32, "\0", STR_PAD_LEFT );
		}
		return $raw;
	}

	/**
	 * Wrap DER in PEM armour.
	 *
	 * @param string $der   DER bytes.
	 * @param string $label PEM label.
	 */
	private static function pem( string $der, string $label ): string {
		return "-----BEGIN {$label}-----\n" . chunk_split( base64_encode( $der ), 64, "\n" ) . "-----END {$label}-----\n"; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- PEM encoding.
	}
}
