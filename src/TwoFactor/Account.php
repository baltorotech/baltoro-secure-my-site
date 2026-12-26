<?php
/**
 * A user's two-factor settings.
 *
 * @package SWPH
 */

namespace SWPH\TwoFactor;

use SWPH\Login\Counter;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Reads and writes one user's two-factor state in user meta.
 *
 * The authenticator secret is encrypted with a key derived from SWPH_GATE_KEY in
 * wp-config.php once approvals are on. It is not tied to the salts, because
 * security tools rotate those often and that would lock everyone out.
 */
final class Account {

	const TOTP    = 'swph_2fa_totp';
	const PENDING = 'swph_2fa_totp_pending';
	const EMAIL   = 'swph_2fa_email_on';
	const SINCE   = 'swph_2fa_since';

	/**
	 * Wrong codes allowed per account in ATTEMPT_WINDOW, across login and profile.
	 */
	const MAX_ATTEMPTS   = 10;
	const ATTEMPT_WINDOW = 900;

	/**
	 * Confirmed authenticator secret, or null.
	 *
	 * @param int $user_id User ID.
	 */
	public static function totp_secret( int $user_id ): ?string {
		$state = get_user_meta( $user_id, self::TOTP, true );
		if ( ! is_array( $state ) ) {
			return null;
		}
		if ( ! empty( $state['sealed'] ) ) {
			return self::unseal( $user_id, (string) $state['sealed'] );
		}
		// Once secrets are sealed, a plain one can only have been written straight
		// into the database, so it is refused.
		if ( empty( $state['secret'] ) || null !== self::seal_key( $user_id ) ) {
			return null;
		}
		return (string) $state['secret'];
	}

	/**
	 * Save the authenticator state, sealed when a key is available.
	 *
	 * @param int    $user_id User ID.
	 * @param string $secret  Base32 secret.
	 * @param int    $last    Last accepted time step.
	 */
	private static function save_totp( int $user_id, string $secret, int $last ): void {
		$sealed = self::seal( $user_id, $secret );
		update_user_meta(
			$user_id,
			self::TOTP,
			null !== $sealed ? array(
				'sealed' => $sealed,
				'last'   => $last,
			) : array(
				'secret' => $secret,
				'last'   => $last,
			)
		);
	}

	/**
	 * Encryption key for one user's authenticator secret: derived from the approval
	 * key in wp-config.php and the user ID, so a database leak alone doesn't reveal
	 * secrets, and a sealed secret can't be copied to another account. Unlike the
	 * salts, that key isn't rotated by other tools.
	 *
	 * @param int $user_id User ID.
	 */
	private static function seal_key( int $user_id ): ?string {
		if ( ! function_exists( 'sodium_crypto_secretbox' ) || ! class_exists( 'SWPH_Gate_Enforcer', false ) ) {
			return null;
		}
		if ( ! \SWPH_Gate_Enforcer::strong() && '' === \SWPH_Gate_Enforcer::$runtime_key ) {
			return null;
		}
		return hash( 'sha256', 'swph-totp|' . $user_id . '|' . \SWPH_Gate_Enforcer::key(), true );
	}

	/**
	 * Encrypt a secret, or null if no key.
	 *
	 * @param int    $user_id User ID.
	 * @param string $secret  Secret.
	 */
	private static function seal( int $user_id, string $secret ): ?string {
		$key = self::seal_key( $user_id );
		if ( null === $key ) {
			return null;
		}
		$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		return base64_encode( $nonce . sodium_crypto_secretbox( $secret, $nonce, $key ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary ciphertext.
	}

	/**
	 * Decrypt a sealed secret.
	 *
	 * @param int    $user_id User ID.
	 * @param string $sealed  Sealed value.
	 */
	private static function unseal( int $user_id, string $sealed ): ?string {
		$key = self::seal_key( $user_id );
		$raw = base64_decode( $sealed, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Binary ciphertext.
		if ( null === $key || false === $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return null;
		}
		$plain = sodium_crypto_secretbox_open( substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), $key );
		return false === $plain ? null : $plain;
	}

	/**
	 * Seal every plain secret, when approvals are turned on. Call while the key is
	 * available in this request.
	 */
	public static function seal_all(): void {
		$ids = get_users(
			array(
				'meta_key' => self::TOTP, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- One-off, when approvals are turned on.
				'fields'   => 'ID',
				'number'   => -1,
			)
		);
		foreach ( $ids as $id ) {
			$state = get_user_meta( (int) $id, self::TOTP, true );
			if ( is_array( $state ) && ! empty( $state['secret'] ) && empty( $state['sealed'] ) ) {
				self::save_totp( (int) $id, (string) $state['secret'], (int) ( $state['last'] ?? 0 ) );
			}
		}
	}

	/**
	 * Whether the user has a sealed secret that can't be opened, for example
	 * because the key line went missing from wp-config.php.
	 *
	 * @param int $user_id User ID.
	 */
	public static function secret_unreadable( int $user_id ): bool {
		$state = get_user_meta( $user_id, self::TOTP, true );
		return is_array( $state ) && ! empty( $state['sealed'] ) && null === self::unseal( $user_id, (string) $state['sealed'] );
	}

	/**
	 * Last time step a code was accepted for, so a code can't be used twice.
	 *
	 * @param int $user_id User ID.
	 */
	public static function totp_last_step( int $user_id ): int {
		$state = get_user_meta( $user_id, self::TOTP, true );
		return is_array( $state ) ? (int) ( $state['last'] ?? 0 ) : 0;
	}

	/**
	 * Check an authenticator code and remember its time step.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Code typed.
	 */
	public static function verify_totp( int $user_id, string $code ): bool {
		$secret = self::totp_secret( $user_id );
		if ( null === $secret ) {
			return false;
		}
		$step = Totp::verify( $secret, $code, self::totp_last_step( $user_id ) );
		if ( null === $step ) {
			return false;
		}
		self::save_totp( $user_id, $secret, $step );
		return true;
	}

	/**
	 * Secret shown during setup, made on first use.
	 *
	 * @param int $user_id User ID.
	 */
	public static function pending_secret( int $user_id ): string {
		$secret = (string) get_user_meta( $user_id, self::PENDING, true );
		if ( '' === $secret ) {
			$secret = Totp::new_secret();
			update_user_meta( $user_id, self::PENDING, $secret );
		}
		return $secret;
	}

	/**
	 * Finish setup if the code matches the pending secret.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Code from the app.
	 */
	public static function confirm_totp( int $user_id, string $code ): bool {
		$secret = (string) get_user_meta( $user_id, self::PENDING, true );
		if ( '' === $secret ) {
			return false;
		}
		$step = Totp::verify( $secret, $code );
		if ( null === $step ) {
			return false;
		}
		/** Fires before a user's authenticator changes. @param int $user_id */
		do_action( 'swph_2fa_totp_changing', $user_id );
		self::save_totp( $user_id, $secret, $step );
		delete_user_meta( $user_id, self::PENDING );
		/** Fires after a user's authenticator changes. @param int $user_id */
		do_action( 'swph_2fa_totp_changed', $user_id );
		return true;
	}

	/**
	 * Turn off the authenticator app.
	 *
	 * @param int $user_id User ID.
	 */
	public static function remove_totp( int $user_id ): void {
		/** This action is documented in confirm_totp(). */
		do_action( 'swph_2fa_totp_changing', $user_id );
		delete_user_meta( $user_id, self::TOTP );
		delete_user_meta( $user_id, self::PENDING );
		/** This action is documented in confirm_totp(). */
		do_action( 'swph_2fa_totp_changed', $user_id );
	}

	/**
	 * Whether the user chose to get codes by email.
	 *
	 * @param int $user_id User ID.
	 */
	public static function email_enabled( int $user_id ): bool {
		return (bool) get_user_meta( $user_id, self::EMAIL, true );
	}

	/**
	 * Turn email codes on or off.
	 *
	 * @param int  $user_id User ID.
	 * @param bool $on      On.
	 */
	public static function set_email( int $user_id, bool $on ): void {
		if ( $on ) {
			update_user_meta( $user_id, self::EMAIL, 1 );
		} else {
			delete_user_meta( $user_id, self::EMAIL );
		}
	}

	/**
	 * Whether the user has set up any second factor.
	 *
	 * @param int $user_id User ID.
	 */
	public static function enrolled( int $user_id ): bool {
		return null !== self::totp_secret( $user_id ) || self::email_enabled( $user_id );
	}

	/**
	 * Whether the user's role must use two-factor. On a network one login works
	 * on every site, so their roles on all of its sites count, whichever site
	 * they log in on.
	 *
	 * @param \WP_User $user User.
	 */
	public static function required( \WP_User $user ): bool {
		$roles = (array) Settings::get( 'twofa_roles', array( 'administrator' ) );
		if ( array_intersect( $roles, (array) $user->roles ) ) {
			return true;
		}
		if ( ! is_multisite() ) {
			return false;
		}
		if ( in_array( 'administrator', $roles, true ) && is_super_admin( $user->ID ) ) {
			return true;
		}
		return array() !== array_intersect( $roles, self::network_roles( $user->ID ) );
	}

	/**
	 * A user's roles on every site of the network, archived ones included.
	 * Read from user meta, which WordPress has already loaded for the user, so
	 * it costs no query however many sites there are.
	 *
	 * @param int $user_id User ID.
	 * @return string[]
	 */
	private static function network_roles( int $user_id ): array {
		global $wpdb;
		$key   = '/^' . preg_quote( $wpdb->base_prefix, '/' ) . '(\d+_)?capabilities$/D';
		$roles = array();
		foreach ( (array) get_user_meta( $user_id ) as $name => $values ) {
			if ( 1 !== preg_match( $key, (string) $name ) ) {
				continue;
			}
			foreach ( (array) $values as $value ) {
				$caps = maybe_unserialize( $value );
				if ( is_array( $caps ) ) {
					$roles = array_merge( $roles, array_keys( array_filter( $caps ) ) );
				}
			}
		}
		return array_values( array_unique( array_map( 'strval', $roles ) ) );
	}

	/**
	 * Seconds left before two-factor becomes compulsory for this user. The grace
	 * period runs from when two-factor was first switched on for the site, or from
	 * when the account was made if that is later, so an attacker's first login to
	 * a dormant admin account doesn't start a fresh clock.
	 *
	 * @param \WP_User $user User.
	 */
	public static function grace_left( \WP_User $user ): int {
		$start      = self::since();
		$registered = isset( $user->user_registered ) ? (int) strtotime( (string) $user->user_registered . ' UTC' ) : 0;
		$start      = max( $start, $registered );
		$days       = max( 0, (int) Settings::get( 'twofa_grace_days', 7 ) );
		return max( 0, $start + $days * DAY_IN_SECONDS - time() );
	}

	/**
	 * When two-factor was first switched on for the site. Set on first use.
	 */
	public static function since(): int {
		$since = (int) get_site_option( self::SINCE, 0 );
		if ( ! $since ) {
			$since = time();
			update_site_option( self::SINCE, $since );
		}
		return $since;
	}

	/**
	 * Count one code attempt for an account, before the code is checked. Returns
	 * false once the account has used up its attempts for now.
	 *
	 * @param int $user_id User ID.
	 */
	public static function code_attempt( int $user_id ): bool {
		return Counter::hit( self::attempt_key( $user_id ), self::ATTEMPT_WINDOW ) <= self::MAX_ATTEMPTS;
	}

	/**
	 * Reset the attempt count after a good code.
	 *
	 * @param int $user_id User ID.
	 */
	public static function clear_attempts( int $user_id ): void {
		Counter::clear( self::attempt_key( $user_id ), self::ATTEMPT_WINDOW );
	}

	/**
	 * Check a code from any factor the user has, to prove a profile change.
	 * Counts toward the attempt limit.
	 *
	 * @param \WP_User $user User.
	 * @param string   $code Code typed.
	 */
	public static function prove( \WP_User $user, string $code ): bool {
		if ( '' === trim( $code ) || ! self::code_attempt( $user->ID ) ) {
			return false;
		}
		$methods = self::methods( $user );
		$ok      = ( in_array( 'totp', $methods, true ) && self::verify_totp( $user->ID, $code ) )
			|| ( in_array( 'email', $methods, true ) && EmailCode::verify( $user->ID, $code ) )
			|| BackupCodes::consume( $user->ID, $code );
		if ( $ok ) {
			self::clear_attempts( $user->ID );
		}
		return $ok;
	}

	/**
	 * Counter key for code attempts.
	 *
	 * @param int $user_id User ID.
	 */
	private static function attempt_key( int $user_id ): string {
		return 'f' . substr( hash_hmac( 'sha256', (string) $user_id, wp_salt( 'nonce' ) ), 0, 24 );
	}

	/**
	 * Whether logging in needs a second step. Users whose role requires it but who
	 * haven't set anything up get codes by email once the grace period ends.
	 *
	 * @param \WP_User $user User.
	 */
	public static function needs_challenge( \WP_User $user ): bool {
		if ( self::enrolled( $user->ID ) ) {
			return true;
		}
		return self::required( $user ) && 0 === self::grace_left( $user );
	}

	/**
	 * Methods the user can use at the login step, best first.
	 *
	 * @param \WP_User $user User.
	 * @return string[] Some of "totp", "email", "backup".
	 */
	public static function methods( \WP_User $user ): array {
		$methods = array();
		if ( null !== self::totp_secret( $user->ID ) ) {
			$methods[] = 'totp';
		}
		if ( self::email_enabled( $user->ID ) || ( ! $methods && self::needs_challenge( $user ) ) ) {
			$methods[] = 'email';
		}
		if ( BackupCodes::remaining( $user->ID ) > 0 ) {
			$methods[] = 'backup';
		}
		return $methods;
	}

	/**
	 * Remove all two-factor settings, for an admin reset.
	 *
	 * @param int $user_id User ID.
	 */
	public static function reset( int $user_id ): void {
		foreach ( array( self::TOTP, self::PENDING, self::EMAIL, BackupCodes::META, EmailCode::META, Manager::STATE, Profile::EMAIL_OK ) as $key ) {
			delete_user_meta( $user_id, $key );
		}
	}
}
