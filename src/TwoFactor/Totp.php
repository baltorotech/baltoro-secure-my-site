<?php
/**
 * Time-based one-time passwords (RFC 6238), as used by authenticator apps.
 *
 * @package SWPH
 */

namespace SWPH\TwoFactor;

defined( 'ABSPATH' ) || exit;

/**
 * TOTP with SHA-1, 6 digits and 30-second steps, which every common app supports.
 */
final class Totp {

	const DIGITS = 6;
	const PERIOD = 30;

	/**
	 * Steps either side of now that are still accepted, for clock drift.
	 */
	const DRIFT = 1;

	const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/**
	 * A new random secret, base32-encoded (160 bits).
	 */
	public static function new_secret(): string {
		return self::base32_encode( random_bytes( 20 ) );
	}

	/**
	 * The code for a secret at a time step.
	 *
	 * @param string $secret Base32 secret.
	 * @param int    $step   Time step (Unix time / 30).
	 */
	public static function code( string $secret, int $step ): string {
		$key     = self::base32_decode( $secret );
		$counter = pack( 'N*', 0 ) . pack( 'N*', $step );
		$hash    = hash_hmac( 'sha1', $counter, $key, true );
		$offset  = ord( $hash[19] ) & 0x0f;
		$binary  = ( ( ord( $hash[ $offset ] ) & 0x7f ) << 24 )
			| ( ( ord( $hash[ $offset + 1 ] ) & 0xff ) << 16 )
			| ( ( ord( $hash[ $offset + 2 ] ) & 0xff ) << 8 )
			| ( ord( $hash[ $offset + 3 ] ) & 0xff );
		return str_pad( (string) ( $binary % ( 10 ** self::DIGITS ) ), self::DIGITS, '0', STR_PAD_LEFT );
	}

	/**
	 * Check a code. Returns the matching time step, or null.
	 *
	 * Codes from a step at or before $last_step are refused, so a code can only be
	 * used once, even inside its 30 seconds.
	 *
	 * @param string   $secret    Base32 secret.
	 * @param string   $code      Code typed by the user.
	 * @param int      $last_step Last step accepted for this user.
	 * @param int|null $now       Unix time, for tests.
	 */
	public static function verify( string $secret, string $code, int $last_step = 0, ?int $now = null ): ?int {
		$code = preg_replace( '/\s+/', '', $code );
		if ( ! is_string( $code ) || ! preg_match( '/^\d{6}$/D', $code ) || '' === $secret ) {
			return null;
		}
		$current = intdiv( null === $now ? time() : $now, self::PERIOD );
		$match   = null;
		// Check every step in the window so timing doesn't reveal which one matched.
		for ( $step = $current - self::DRIFT; $step <= $current + self::DRIFT; $step++ ) {
			if ( hash_equals( self::code( $secret, $step ), $code ) && $step > $last_step ) {
				$match = $step;
			}
		}
		return $match;
	}

	/**
	 * The otpauth:// URI for QR codes.
	 *
	 * @param string $secret  Base32 secret.
	 * @param string $account Account label, such as the email.
	 * @param string $issuer  Issuer, such as the site name.
	 */
	public static function uri( string $secret, string $account, string $issuer ): string {
		$label = rawurlencode( $issuer ) . ':' . rawurlencode( $account );
		return 'otpauth://totp/' . $label . '?secret=' . $secret . '&issuer=' . rawurlencode( $issuer ) . '&algorithm=SHA1&digits=' . self::DIGITS . '&period=' . self::PERIOD;
	}

	/**
	 * Base32 encode (RFC 4648, no padding).
	 *
	 * @param string $data Raw bytes.
	 */
	public static function base32_encode( string $data ): string {
		$bits = '';
		foreach ( str_split( $data ) as $char ) {
			$bits .= str_pad( decbin( ord( $char ) ), 8, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$out .= self::ALPHABET[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $out;
	}

	/**
	 * Base32 decode. Ignores spaces, case and padding; drops invalid characters.
	 *
	 * @param string $data Base32 text.
	 */
	public static function base32_decode( string $data ): string {
		$data = strtoupper( (string) preg_replace( '/[^A-Za-z2-7]/', '', $data ) );
		$bits = '';
		foreach ( str_split( $data ) as $char ) {
			$bits .= str_pad( decbin( strpos( self::ALPHABET, $char ) ), 5, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 8 ) as $byte ) {
			if ( 8 === strlen( $byte ) ) {
				$out .= chr( bindec( $byte ) );
			}
		}
		return $out;
	}
}
