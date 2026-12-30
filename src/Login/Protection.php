<?php
/**
 * Limits failed logins on every login path and locks out attackers.
 *
 * @package SWPH
 */

namespace SWPH\Login;

use SWPH\Module;
use SWPH\Plugin;
use SWPH\Request;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Two limits work together:
 *
 * - Per IP (IPv6 grouped by /64): a few failures lock that address out, even for
 *   the right password.
 * - Per account: many failures from anywhere lock the account, but only for
 *   browsers that have never logged in to it. A device the owner has used before
 *   carries a signed cookie and is never caught by the account lock, so an
 *   attacker who knows the username can't lock the real owner out.
 *
 * Enforcement runs on the authenticate filter after core's handlers, which covers
 * wp-login.php, XML-RPC (including system.multicall) and WooCommerce. REST requests
 * with application passwords skip that filter, so they are checked separately.
 * Logins that never call authenticate, such as Jetpack SSO, are not limited here.
 */
final class Protection implements Module {

	/**
	 * Names attackers try first. Trying one, when no such user exists, counts as
	 * several failures.
	 */
	const BAIT_USERNAMES = array( 'admin', 'administrator', 'root', 'test', 'user', 'wpadmin', 'webmaster' );

	/**
	 * Names new accounts may not use.
	 */
	const RESERVED_USERNAMES = array( 'admin', 'administrator', 'root', 'webmaster', 'wpadmin' );

	/**
	 * How many failures a bait name counts as.
	 */
	const BAIT_WEIGHT = 3;

	/**
	 * Longest lockout, in seconds.
	 */
	const MAX_LOCKOUT = DAY_IN_SECONDS;

	/**
	 * Device cookie lifetime.
	 */
	const DEVICE_TTL = YEAR_IN_SECONDS;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		if ( ! Settings::module_enabled( 'login' ) ) {
			return;
		}
		add_filter( 'authenticate', array( $this, 'enforce' ), 99, 3 );
		add_action( 'wp_login_failed', array( $this, 'record_failure' ), 10, 2 );
		add_action( 'wp_authenticate_application_password_errors', array( $this, 'enforce_app_password' ), 10, 1 );
		add_action( 'application_password_failed_authentication', array( $this, 'record_app_password_failure' ) );
		add_action( 'wp_login', array( $this, 'record_success' ), 10, 2 );
		add_filter( 'lostpassword_errors', array( $this, 'generic_lostpassword_errors' ) );
		add_filter( 'illegal_user_logins', array( $this, 'illegal_logins' ) );
		add_filter( 'swph_login_locked', array( $this, 'locked_seconds' ), 10, 2 );
		add_action( 'swph_daily', array( Counter::class, 'prune' ) );
		// Count lockouts for the dashboard widget.
		add_action( 'swph_lockout', array( \SWPH\Firewall\Log::class, 'lockout' ), 10, 0 );
		if ( ! wp_next_scheduled( 'swph_daily' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'swph_daily' );
		}
	}

	/**
	 * Setting defaults.
	 *
	 * @param array $defaults Defaults.
	 */
	public static function defaults( array $defaults ): array {
		return array_merge(
			$defaults,
			array(
				'module_login'        => true,
				'login_max_attempts'  => 5,
				'login_user_max'      => 20,
				'login_window'        => 15 * MINUTE_IN_SECONDS,
				'login_lockout'       => 15 * MINUTE_IN_SECONDS,
				'login_allowlist'     => array(),
				'login_bait'          => true,
				'login_generic_error' => true,
				'ip_header'           => '',
				'trusted_proxies'     => array(),
			)
		);
	}

	/**
	 * Refuse locked-out logins and hide which part of a failed login was wrong.
	 *
	 * @param \WP_User|\WP_Error|null $user     Result so far.
	 * @param string                  $username Username or email.
	 * @param string                  $password Password.
	 * @return \WP_User|\WP_Error|null
	 */
	public function enforce( $user, $username = '', $password = '' ) {
		unset( $password );
		if ( Plugin::in_recovery_mode() || $this->allowlisted() ) {
			return $user;
		}

		$locked_for = $this->locked_for( $this->ip_key() );
		$account    = $this->find_user( is_string( $username ) ? $username : '' );
		if ( ! $locked_for && $account && ! $this->known_device( $account->ID ) ) {
			$locked_for = $this->locked_for( $this->user_key( $account->ID ) );
		}
		if ( $locked_for > 0 ) {
			return $this->lockout_error( $locked_for );
		}

		if ( is_wp_error( $user ) && Settings::get( 'login_generic_error', true ) ) {
			$codes = $user->get_error_codes();
			if ( array_intersect( array( 'invalid_username', 'invalid_email' ), $codes ) ) {
				// Spend the same time as a real password check, so timing doesn't reveal which usernames exist.
				wp_check_password( 'swph-timing', $this->dummy_hash() );
			}
			if ( array_intersect( array( 'invalid_username', 'invalid_email', 'incorrect_password' ), $codes ) ) {
				return new \WP_Error( 'swph_invalid_login', __( 'The username or password is incorrect.', 'baltoro-secure-my-site' ) );
			}
		}
		return $user;
	}

	/**
	 * Hide whether a lost-password request matched an account.
	 *
	 * Core answers "There is no account with that username or email address",
	 * which lets anyone check which usernames and emails exist. With generic
	 * login errors on, that answer becomes the same wording a successful
	 * request gets. Empty input keeps core's behaviour, since it reveals
	 * nothing about any account.
	 *
	 * @param \WP_Error $errors Errors so far.
	 * @return \WP_Error
	 */
	public function generic_lostpassword_errors( $errors ) {
		if ( ! $errors instanceof \WP_Error || Plugin::in_recovery_mode() || $this->allowlisted() ) {
			return $errors;
		}
		if ( ! Settings::get( 'login_generic_error', true ) ) {
			return $errors;
		}
		$revealing = array_intersect( array( 'invalidcombo', 'invalid_email', 'invalid_username' ), $errors->get_error_codes() );
		if ( ! $revealing ) {
			return $errors;
		}
		foreach ( $revealing as $code ) {
			$errors->remove( $code );
		}
		$errors->add( 'swph_lost_password', __( 'If an account exists for that username or email, we\'ve sent a link to reset the password.', 'baltoro-secure-my-site' ) );
		return $errors;
	}

	/**
	 * Refuse application passwords from a locked-out IP over REST, which doesn't
	 * use the authenticate filter.
	 *
	 * @param \WP_Error $error Errors so far; adding one rejects the password.
	 */
	public function enforce_app_password( $error ): void {
		if ( ! $error instanceof \WP_Error || Plugin::in_recovery_mode() || $this->allowlisted() ) {
			return;
		}
		$locked_for = $this->locked_for( $this->ip_key() );
		if ( $locked_for > 0 ) {
			$error->add( 'swph_locked_out', $this->lockout_error( $locked_for )->get_error_message() );
		}
	}

	/**
	 * Count a failed login.
	 *
	 * @param string         $username Username or email tried.
	 * @param \WP_Error|null $error    Why it failed.
	 */
	public function record_failure( $username, $error = null ): void {
		if ( Plugin::in_recovery_mode() || $this->allowlisted() ) {
			return;
		}
		// A refused attempt during a lockout is not a new guess, and neither is the
		// right password refused because it has leaked.
		if ( $error instanceof \WP_Error && array_intersect( array( 'swph_locked_out', LeakedPasswords::REFUSED ), $error->get_error_codes() ) ) {
			return;
		}
		// The CAPTCHA comes before the password. Without an answer no password was
		// tried, and an answer nobody could check is not the visitor's fault, so
		// neither counts. An answer Cloudflare refused counts for the address only:
		// it says nothing about the account, so it must not help lock its owner out.
		$codes = $error instanceof \WP_Error ? $error->get_error_codes() : array();
		if ( array_intersect( array( Captcha::MISSING, Captcha::UNCHECKED ), $codes ) ) {
			return;
		}
		$refused  = in_array( Captcha::REFUSED, $codes, true );
		$username = is_string( $username ) && ! $refused ? $username : '';
		$account  = $this->find_user( $username );
		$weight   = ( ! $account && $this->is_bait( $username ) ) ? self::BAIT_WEIGHT : 1;
		$window   = $this->window();

		if ( Counter::hit( $this->ip_key(), $window, $weight ) >= max( 1, (int) Settings::get( 'login_max_attempts', 5 ) ) ) {
			$this->lock( $this->ip_key(), 'ip', 1 === $weight ? 'attempts' : 'bait' );
		}
		// Only real accounts get a counter, so sprayed names can't fill the database.
		if ( $account && Counter::hit( $this->user_key( $account->ID ), $window ) >= max( 1, (int) Settings::get( 'login_user_max', 20 ) ) ) {
			$this->lock( $this->user_key( $account->ID ), 'user', 'attempts' );
		}
	}

	/**
	 * Count a failed application password over REST. Over XML-RPC the failure is
	 * already counted by wp_login_failed.
	 *
	 * @param \WP_Error $error Error.
	 */
	public function record_app_password_failure( $error ): void {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return;
		}
		$this->record_failure( '', $error );
	}

	/**
	 * After a good login, clear the account's counter and remember this device.
	 * The IP counter is left alone, so an attacker can't reset it by logging in
	 * to an account of their own.
	 *
	 * @param string        $username Username.
	 * @param \WP_User|null $user     User.
	 */
	public function record_success( $username, $user = null ): void {
		unset( $username );
		if ( ! $user instanceof \WP_User ) {
			return;
		}
		Counter::clear( $this->user_key( $user->ID ), $this->window() );
		$this->remember_device( $user->ID );
	}

	/**
	 * Seconds left on any lockout that applies to this visitor and account, for
	 * later login steps such as two-factor codes.
	 *
	 * @param int $seconds Seconds from earlier filters.
	 * @param int $user_id Account being logged in to.
	 */
	public function locked_seconds( $seconds, $user_id = 0 ): int {
		if ( Plugin::in_recovery_mode() || $this->allowlisted() ) {
			return (int) $seconds;
		}
		$locked = $this->locked_for( $this->ip_key() );
		if ( ! $locked && $user_id > 0 && ! $this->known_device( (int) $user_id ) ) {
			$locked = $this->locked_for( $this->user_key( (int) $user_id ) );
		}
		return max( (int) $seconds, $locked );
	}

	/**
	 * Stop new accounts using reserved names.
	 *
	 * @param array $logins Disallowed logins.
	 */
	public function illegal_logins( $logins ): array {
		return array_values( array_unique( array_merge( (array) $logins, self::RESERVED_USERNAMES ) ) );
	}

	/**
	 * Seconds left on a lockout, or 0.
	 *
	 * @param string $key Lock key.
	 */
	public function locked_for( string $key ): int {
		$state = get_site_transient( 'swph_lock_' . $key );
		if ( ! is_array( $state ) || empty( $state['until'] ) ) {
			return 0;
		}
		return max( 0, (int) $state['until'] - time() );
	}

	/**
	 * Lock a key out. Repeat lockouts double, up to a day; the doubling resets
	 * after a day without a lockout.
	 *
	 * @param string $key    Lock key.
	 * @param string $kind   "ip" or "user".
	 * @param string $reason "attempts" or "bait".
	 */
	private function lock( string $key, string $kind, string $reason ): void {
		$name  = 'swph_lock_' . $key;
		$state = get_site_transient( $name );
		$state = is_array( $state ) ? $state : array();
		if ( ! empty( $state['until'] ) && (int) $state['until'] > time() ) {
			return;
		}
		$strikes = ( ! empty( $state['until'] ) && time() - (int) $state['until'] < DAY_IN_SECONDS ) ? (int) ( $state['strikes'] ?? 0 ) : 0;
		++$strikes;
		$base   = max( 60, (int) Settings::get( 'login_lockout', 900 ) );
		$length = (int) min( self::MAX_LOCKOUT, $base * ( 2 ** min( 10, $strikes - 1 ) ) );
		set_site_transient(
			$name,
			array(
				'until'   => time() + $length,
				'strikes' => $strikes,
			),
			$length + DAY_IN_SECONDS
		);
		Counter::clear( $key, $this->window() );

		/**
		 * Fires when an IP or account is locked out.
		 *
		 * @param string $kind   "ip" or "user".
		 * @param int    $length Lockout length in seconds.
		 * @param string $reason "attempts" or "bait".
		 * @param string $ip     The visitor's IP.
		 */
		do_action( 'swph_lockout', $kind, $length, $reason, Request::ip() );
	}

	/**
	 * Find the account a login name or email belongs to.
	 *
	 * @param string $login Username or email.
	 * @return \WP_User|null
	 */
	public function find_user( string $login ): ?\WP_User {
		if ( '' === $login ) {
			return null;
		}
		$user = get_user_by( 'login', $login );
		if ( ! $user && is_email( $login ) ) {
			$user = get_user_by( 'email', $login );
		}
		return $user instanceof \WP_User ? $user : null;
	}

	/**
	 * Whether a username is a bait name.
	 *
	 * @param string $username Username.
	 */
	private function is_bait( string $username ): bool {
		return Settings::get( 'login_bait', true ) && in_array( strtolower( $username ), self::BAIT_USERNAMES, true );
	}

	/**
	 * Whether this login needs no CAPTCHA: the visitor's address is on the owner's
	 * allow list, or this browser has logged in to the account before.
	 *
	 * @param string $login Username or email.
	 */
	public function trusted_visitor( string $login ): bool {
		if ( $this->allowlisted() ) {
			return true;
		}
		$account = $this->find_user( $login );
		return $account && $this->known_device( $account->ID );
	}

	/**
	 * Whether the visitor's IP is on the owner's allow list.
	 */
	private function allowlisted(): bool {
		return Request::ip_in( Request::ip(), (array) Settings::get( 'login_allowlist', array() ) );
	}

	/**
	 * Counter window in seconds.
	 */
	private function window(): int {
		return max( 60, (int) Settings::get( 'login_window', 900 ) );
	}

	/**
	 * Key for the visitor's IP. Hashed, so IPs aren't stored in plain text.
	 */
	private function ip_key(): string {
		return 'i' . $this->hash( Request::limit_key( Request::ip() ) );
	}

	/**
	 * Key for an account.
	 *
	 * @param int $user_id User ID.
	 */
	private function user_key( int $user_id ): string {
		return 'u' . $this->hash( (string) $user_id );
	}

	/**
	 * Short keyed hash.
	 *
	 * @param string $value Value.
	 */
	private function hash( string $value ): string {
		return substr( hash_hmac( 'sha256', $value, wp_salt( 'nonce' ) ), 0, 24 );
	}

	/**
	 * Lockout error.
	 *
	 * @param int $seconds Seconds left.
	 */
	private function lockout_error( int $seconds ): \WP_Error {
		return new \WP_Error(
			'swph_locked_out',
			sprintf(
				/* translators: %d: minutes until the lockout ends. */
				__( 'Too many failed login attempts. Please try again in %d minutes.', 'baltoro-secure-my-site' ),
				(int) ceil( $seconds / MINUTE_IN_SECONDS )
			)
		);
	}

	/**
	 * Device cookie name.
	 */
	private function device_cookie_name(): string {
		return 'swph_device_' . ( defined( 'COOKIEHASH' ) ? COOKIEHASH : md5( home_url() ) );
	}

	/**
	 * Signature for a device cookie. Rotating the user's device salt revokes all
	 * of their device cookies.
	 *
	 * @param int    $user_id User ID.
	 * @param string $token   Random token.
	 */
	private function device_signature( int $user_id, string $token ): string {
		$salt = (string) get_user_meta( $user_id, 'swph_device_salt', true );
		if ( '' === $salt ) {
			$salt = wp_generate_password( 32, false );
			update_user_meta( $user_id, 'swph_device_salt', $salt );
		}
		return hash_hmac( 'sha256', $user_id . '|' . $token . '|' . $salt, wp_salt( 'auth' ) );
	}

	/**
	 * Whether this browser has logged in to the account before.
	 *
	 * @param int $user_id User ID.
	 */
	public function known_device( int $user_id ): bool {
		$name = $this->device_cookie_name();
		if ( empty( $_COOKIE[ $name ] ) ) {
			return false;
		}
		$parts = explode( '|', sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) ) );
		if ( 3 !== count( $parts ) || (int) $parts[0] !== $user_id ) {
			return false;
		}
		return hash_equals( $this->device_signature( $user_id, $parts[1] ), $parts[2] );
	}

	/**
	 * Remember this browser for the account.
	 *
	 * @param int $user_id User ID.
	 */
	public function remember_device( int $user_id ): void {
		if ( headers_sent() || $this->known_device( $user_id ) ) {
			return;
		}
		$token = wp_generate_password( 20, false );
		setcookie(
			$this->device_cookie_name(),
			$user_id . '|' . $token . '|' . $this->device_signature( $user_id, $token ),
			array(
				'expires'  => time() + self::DEVICE_TTL,
				'path'     => defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => defined( 'COOKIE_DOMAIN' ) ? (string) COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * A password hash to check against, so failed lookups cost the same time.
	 */
	private function dummy_hash(): string {
		$hash = get_site_transient( 'swph_dummy_hash' );
		if ( ! is_string( $hash ) || '' === $hash ) {
			$hash = wp_hash_password( wp_generate_password( 20 ) );
			set_site_transient( 'swph_dummy_hash', $hash, WEEK_IN_SECONDS );
		}
		return $hash;
	}
}
