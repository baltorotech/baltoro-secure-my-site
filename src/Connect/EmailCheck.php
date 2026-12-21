<?php
/**
 * Confirms the opted-in email address with a 6-digit code.
 *
 * @package SWPH
 */

namespace SWPH\Connect;

defined( 'ABSPATH' ) || exit;

/**
 * The code goes out by the site's own mail first. If it doesn't arrive, the
 * admin can ask BaltoroTech's mail service to send one instead.
 *
 * Only a keyed hash of the code is stored, with its expiry and the number
 * of tries. A try is counted before the code is compared, and after five the
 * check locks until a new code is sent.
 */
final class EmailCheck {

	/**
	 * Seconds a code stays valid.
	 */
	const LIFETIME = 15 * MINUTE_IN_SECONDS;

	/**
	 * Tries before the check locks.
	 */
	const MAX_TRIES = 5;

	/**
	 * Seconds before the admin can ask BaltoroTech to send the code.
	 */
	const FALLBACK_AFTER = 2 * MINUTE_IN_SECONDS;

	/**
	 * Make a new code, store its hash and email it from this site.
	 *
	 * @param int    $user_id User who asked.
	 * @param string $email   Address to check.
	 * @param int    $now     Unix time.
	 * @return bool Whether wp_mail accepted the message.
	 */
	public static function start( int $user_id, string $email, int $now ): bool {
		$code    = str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
		$expires = $now + self::LIFETIME;
		Account::save(
			array(
				'code' => array(
					'hash'    => self::hash( $code, $user_id, $email, $expires ),
					'user'    => $user_id,
					'expires' => $expires,
					'tries'   => 0,
					'sent_at' => $now,
					'via'     => 'site',
				),
			)
		);
		$body = sprintf(
			/* translators: %s: six-digit code. */
			__( "Your Baltoro Secure My Site code is: %s\n\nEnter it on the Connect screen in your WordPress dashboard within 15 minutes. It confirms that security alerts for this site can reach this address.\n\nIf you didn't ask for this code, you can ignore this email.", 'baltoro-secure-my-site' ),
			$code
		);
		return (bool) wp_mail( $email, __( 'Your Baltoro Secure My Site code', 'baltoro-secure-my-site' ), $body, array( 'X-SWPH-Mail: verify' ) );
	}

	/**
	 * The keyed hash of a code.
	 *
	 * @param string $code    Code.
	 * @param int    $user_id User.
	 * @param string $email   Address.
	 * @param int    $expires Expiry.
	 */
	public static function hash( string $code, int $user_id, string $email, int $expires ): string {
		return hash_hmac( 'sha256', $code . '|' . $user_id . '|' . strtolower( $email ) . '|' . $expires, wp_salt( 'auth' ) );
	}

	/**
	 * Check a typed code.
	 *
	 * @param string $typed   What the admin typed.
	 * @param int    $user_id Current user.
	 * @param int    $now     Unix time.
	 * @return string 'ok', 'wrong', 'locked', 'expired', 'none' (no code sent), or for a code
	 *                sent by BaltoroTech the result of the remote check ('ok', 'wrong', 'failed').
	 */
	public static function check( string $typed, int $user_id, int $now ): string {
		$account = Account::get();
		$pending = is_array( $account['code'] ) ? $account['code'] : array();
		if ( array() === $pending ) {
			return 'none';
		}
		$tries = (int) ( $pending['tries'] ?? 0 );
		if ( $tries >= self::MAX_TRIES ) {
			return 'locked';
		}
		// Count the try first, so failing to save can't give unlimited tries.
		$pending['tries'] = $tries + 1;
		Account::save( array( 'code' => $pending ) );

		$typed = preg_replace( '/\D/', '', $typed );
		$fresh = (int) ( $pending['expires'] ?? 0 ) >= $now;
		if ( $fresh && 6 === strlen( (string) $typed ) && hash_equals( (string) ( $pending['hash'] ?? '' ), self::hash( (string) $typed, $user_id, (string) $account['email'], (int) $pending['expires'] ) ) ) {
			Account::save(
				array(
					'verified' => true,
					'channel'  => 'site',
					'code'     => array(),
				)
			);
			return 'ok';
		}
		if ( 'ses' === ( $pending['via'] ?? '' ) && 6 === strlen( (string) $typed ) ) {
			$result = Client::request( 'POST', '/v1/verify/confirm', array( 'code' => (string) $typed ) );
			if ( 200 === $result['status'] ) {
				Account::save(
					array(
						'verified'     => true,
						'ses_verified' => true,
						'channel'      => 'ses',
						'code'         => array(),
					)
				);
				return 'ok';
			}
			return in_array( $result['status'], array( 400, 403, 422, 429 ), true ) ? 'wrong' : 'failed';
		}
		if ( ! $fresh ) {
			return 'expired';
		}
		return $pending['tries'] >= self::MAX_TRIES ? 'locked' : 'wrong';
	}

	/**
	 * Ask BaltoroTech's mail service to send a code.
	 *
	 * @param int $now Unix time.
	 * @return string 'sent', 'unavailable' (the mail service isn't running yet), 'limit' or 'failed'.
	 */
	public static function send_through_baltorotech( int $now ): string {
		$result = Client::request( 'POST', '/v1/verify/send' );
		if ( 200 === $result['status'] ) {
			$pending            = Account::get()['code'];
			$pending            = is_array( $pending ) ? $pending : array();
			$pending['via']     = 'ses';
			$pending['tries']   = 0;
			$pending['sent_at'] = $now;
			Account::save( array( 'code' => $pending ) );
			return 'sent';
		}
		if ( 503 === $result['status'] && 'ses_unavailable' === ( $result['body']['error'] ?? '' ) ) {
			return 'unavailable';
		}
		return 429 === $result['status'] ? 'limit' : 'failed';
	}

	/**
	 * Whether the "send it through BaltoroTech" offer should show.
	 *
	 * @param int $now Unix time.
	 */
	public static function fallback_ready( int $now ): bool {
		$pending = Account::get()['code'];
		return is_array( $pending ) && isset( $pending['sent_at'] ) && 'ses' !== ( $pending['via'] ?? '' ) && $now - (int) $pending['sent_at'] >= self::FALLBACK_AFTER;
	}
}
