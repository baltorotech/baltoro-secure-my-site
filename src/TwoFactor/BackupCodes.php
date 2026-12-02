<?php
/**
 * One-time backup codes for when the phone is lost.
 *
 * @package SWPH
 */

namespace SWPH\TwoFactor;

defined( 'ABSPATH' ) || exit;

/**
 * Ten codes, stored only as password hashes, each usable once.
 */
final class BackupCodes {

	const META  = 'swph_2fa_backup';
	const COUNT = 10;

	/**
	 * Make a new set of codes, replacing any old ones. Returns them in plain text
	 * once, for the user to save.
	 *
	 * @param int $user_id User ID.
	 * @return string[]
	 */
	public static function generate( int $user_id ): array {
		$codes  = array();
		$hashes = array();
		for ( $i = 0; $i < self::COUNT; $i++ ) {
			$code     = self::random_code();
			$codes[]  = $code;
			$hashes[] = wp_hash_password( self::normalise( $code ) );
		}
		update_user_meta( $user_id, self::META, $hashes );
		return $codes;
	}

	/**
	 * Check a code and use it up.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Code typed.
	 */
	public static function consume( int $user_id, string $code ): bool {
		$code   = self::normalise( $code );
		$hashes = get_user_meta( $user_id, self::META, true );
		if ( '' === $code || ! is_array( $hashes ) ) {
			return false;
		}
		foreach ( $hashes as $i => $hash ) {
			if ( wp_check_password( $code, $hash, $user_id ) ) {
				unset( $hashes[ $i ] );
				update_user_meta( $user_id, self::META, array_values( $hashes ) );
				return true;
			}
		}
		return false;
	}

	/**
	 * How many unused codes are left.
	 *
	 * @param int $user_id User ID.
	 */
	public static function remaining( int $user_id ): int {
		$hashes = get_user_meta( $user_id, self::META, true );
		return is_array( $hashes ) ? count( $hashes ) : 0;
	}

	/**
	 * A code like "k7f2-9qxm-3hdp": 12 characters from an alphabet without look-alikes.
	 */
	private static function random_code(): string {
		$alphabet = 'abcdefghjkmnpqrstuvwxyz23456789';
		$out      = '';
		for ( $i = 0; $i < 12; $i++ ) {
			$out .= $alphabet[ random_int( 0, strlen( $alphabet ) - 1 ) ];
		}
		return implode( '-', str_split( $out, 4 ) );
	}

	/**
	 * Lower case, no spaces or dashes.
	 *
	 * @param string $code Code.
	 */
	private static function normalise( string $code ): string {
		return strtolower( (string) preg_replace( '/[^A-Za-z0-9]/', '', $code ) );
	}
}
