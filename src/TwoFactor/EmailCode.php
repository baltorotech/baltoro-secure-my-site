<?php
/**
 * Codes sent by email, as a fallback for users without an authenticator app.
 *
 * @package SWPH
 */

namespace SWPH\TwoFactor;

defined( 'ABSPATH' ) || exit;

/**
 * A 6-digit code valid for 10 minutes, 5 tries, at most one email a minute.
 */
final class EmailCode {

	const META     = 'swph_2fa_email';
	const TTL      = 600;
	const TRIES    = 5;
	const COOLDOWN = 60;

	/**
	 * Send a new code, unless one was sent less than a minute ago.
	 *
	 * @param \WP_User $user User.
	 * @return bool Whether an email was sent.
	 */
	public static function send( \WP_User $user ): bool {
		$state = get_user_meta( $user->ID, self::META, true );
		if ( is_array( $state ) && time() - (int) ( $state['sent'] ?? 0 ) < self::COOLDOWN ) {
			return false;
		}
		$code = str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
		update_user_meta(
			$user->ID,
			self::META,
			array(
				'hash'  => wp_hash_password( $code ),
				'sent'  => time(),
				'tries' => 0,
			)
		);
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		return (bool) wp_mail(
			$user->user_email,
			/* translators: %s: site name. */
			sprintf( __( '[%s] Your login code', 'baltoro-secure-my-site' ), $site ),
			/* translators: 1: code, 2: minutes it is valid. */
			sprintf( __( "Your login code is %1\$s\n\nIt expires in %2\$d minutes. If you didn't try to log in, change your password now.", 'baltoro-secure-my-site' ), $code, (int) ( self::TTL / 60 ) )
		);
	}

	/**
	 * Whether a code was sent and can still be used.
	 *
	 * @param int $user_id User ID.
	 */
	public static function pending( int $user_id ): bool {
		$state = get_user_meta( $user_id, self::META, true );
		return is_array( $state ) && ! empty( $state['hash'] ) && time() - (int) ( $state['sent'] ?? 0 ) <= self::TTL && (int) ( $state['tries'] ?? 0 ) < self::TRIES;
	}

	/**
	 * Check a code. A code works once; after 5 wrong tries it stops working.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Code typed.
	 */
	public static function verify( int $user_id, string $code ): bool {
		$state = get_user_meta( $user_id, self::META, true );
		$code  = (string) preg_replace( '/\D/', '', $code );
		if ( ! is_array( $state ) || empty( $state['hash'] ) || time() - (int) $state['sent'] > self::TTL || (int) $state['tries'] >= self::TRIES ) {
			return false;
		}
		if ( 6 === strlen( $code ) && wp_check_password( $code, $state['hash'], $user_id ) ) {
			delete_user_meta( $user_id, self::META );
			return true;
		}
		++$state['tries'];
		update_user_meta( $user_id, self::META, $state );
		return false;
	}
}
