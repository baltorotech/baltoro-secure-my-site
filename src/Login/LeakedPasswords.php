<?php
/**
 * Refuses passwords that have leaked in a known data breach.
 *
 * @package SWPH
 */

namespace SWPH\Login;

use SWPH\Admin\Page;
use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;
use SWPH\TwoFactor\Account;

defined( 'ABSPATH' ) || exit;

/**
 * Off until the owner turns it on, because it asks an outside service.
 *
 * - A new password is checked wherever one is chosen: the profile and new-user
 *   screens, the password reset page, the REST API and WooCommerce accounts.
 * - Accounts that can do more than read are also checked when they log in. A
 *   leaked password alone then only works on a browser that has logged in to
 *   the account before. Elsewhere it takes a second step or a password reset.
 *
 * Only the first five characters of the password's SHA-1 hash leave the site
 * (Have I Been Pwned's k-anonymity search). If the service can't be reached,
 * the password is let through: an outage must never lock anyone out.
 */
final class LeakedPasswords implements Module {

	/**
	 * The range search. The five-character hash prefix goes on the end.
	 */
	const ENDPOINT = 'https://api.pwnedpasswords.com/range/';

	/**
	 * User meta: fingerprint of the stored password hash found to be leaked.
	 */
	const LEAKED = 'swph_leaked_password';

	/**
	 * User meta: "fingerprint|time" of the last check that found no leak.
	 */
	const CLEAN = 'swph_password_checked';

	/**
	 * Site transient set after a failed request, so an outage slows one login, not all.
	 */
	const PAUSE = 'swph_leaked_pause';

	/**
	 * Error code of a login refused for a leaked password.
	 */
	const REFUSED = 'swph_leaked_password';

	/**
	 * Days before a clean password is checked again, for newer breaches.
	 */
	const RECHECK_DAYS = 30;

	/**
	 * Seconds to wait for the service.
	 */
	const TIMEOUT = 3;

	/**
	 * User an application password was just accepted for.
	 *
	 * @var int
	 */
	private $app_user = 0;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		if ( ! self::on() ) {
			return;
		}
		add_action( 'user_profile_update_errors', array( $this, 'check_profile' ), 10, 3 );
		add_action( 'validate_password_reset', array( $this, 'check_reset' ), 10, 2 );
		add_filter( 'rest_request_before_callbacks', array( $this, 'check_rest' ), 10, 3 );
		add_action( 'woocommerce_save_account_details_errors', array( $this, 'check_account_details' ), 10, 2 );
		add_filter( 'woocommerce_process_registration_errors', array( $this, 'check_registration' ), 10, 3 );
		add_action( 'woocommerce_after_checkout_validation', array( $this, 'check_checkout' ), 10, 2 );

		add_action( 'application_password_did_authenticate', array( $this, 'note_app_password' ) );
		// After the lockout check, which runs at 99 and registers first, and before the second step at 100.
		add_filter( 'authenticate', array( $this, 'check_login' ), 99, 3 );
		add_action( 'admin_notices', array( $this, 'notice' ) );
		add_action( 'network_admin_notices', array( $this, 'notice' ) );
	}

	/**
	 * Setting defaults.
	 *
	 * @param array $defaults Defaults.
	 */
	public static function defaults( array $defaults ): array {
		return array_merge( $defaults, array( 'leaked_passwords' => false ) );
	}

	/**
	 * Turn the check on, and remember this browser for the admin doing it. Their
	 * session may be older than the plugin, and then the browser isn't known yet.
	 */
	public static function turn_on(): void {
		if ( Settings::get( 'leaked_passwords', false ) ) {
			return;
		}
		Settings::set( 'leaked_passwords', true );
		$user_id = get_current_user_id();
		if ( $user_id && Settings::module_enabled( 'login' ) ) {
			( new Protection() )->remember_device( $user_id );
		}
	}

	/**
	 * Whether the check is in effect.
	 */
	public static function on(): bool {
		return Settings::module_enabled( 'leaked_passwords' ) && Settings::get( 'leaked_passwords', false ) && ! Plugin::in_recovery_mode();
	}

	/**
	 * Whether a password is in the breach list.
	 *
	 * @param string $password Password, as typed or as WordPress passes it (slashed).
	 * @return bool|null Null when the service could not answer.
	 */
	public static function is_leaked( string $password ): ?bool {
		// Core passes some passwords slashed. They differ only if they hold a quote or a backslash.
		foreach ( array_unique( array( $password, (string) wp_unslash( $password ) ) ) as $candidate ) {
			$found = self::lookup( strtoupper( sha1( $candidate ) ) );
			if ( false !== $found ) {
				return $found;
			}
		}
		return false;
	}

	/**
	 * Search for one hash.
	 *
	 * @param string $hash Upper-case SHA-1 hash. Only its first five characters are sent.
	 */
	private static function lookup( string $hash ): ?bool {
		if ( get_site_transient( self::PAUSE ) ) {
			return null;
		}
		$response = wp_remote_get(
			self::ENDPOINT . substr( $hash, 0, 5 ),
			array(
				'timeout'     => self::TIMEOUT,
				'redirection' => 0,
				// Replaces WordPress's own user agent, which carries the site address.
				'user-agent'  => 'Baltoro-Secure-My-Site',
				// Pads every answer to a similar size, so its length says nothing about the prefix.
				'headers'     => array( 'Add-Padding' => 'true' ),
			)
		);
		$body     = is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ? '' : (string) wp_remote_retrieve_body( $response );
		if ( 1 !== preg_match( '/^[0-9A-F]{35}:\d+\s*$/mi', $body ) ) {
			set_site_transient( self::PAUSE, 1, 5 * MINUTE_IN_SECONDS );
			return null;
		}
		return self::listed( substr( $hash, 5 ), $body );
	}

	/**
	 * Whether an answer lists a hash ending. Padding rows have a count of 0.
	 *
	 * @param string $suffix Last 35 characters of the hash, upper case.
	 * @param string $body   Lines of "SUFFIX:COUNT".
	 */
	public static function listed( string $suffix, string $body ): bool {
		return 1 === preg_match( '/^' . preg_quote( $suffix, '/' ) . ':0*[1-9]\d*\s*$/mi', $body );
	}

	/**
	 * Refuse a leaked password when one is being chosen.
	 *
	 * @param \WP_Error $errors   Errors so far.
	 * @param mixed     $password New password.
	 */
	private function refuse_new( $errors, $password ): void {
		if ( $errors instanceof \WP_Error && is_string( $password ) && '' !== $password && true === self::is_leaked( $password ) ) {
			$errors->add( 'pass', self::new_message(), array( 'form-field' => 'pass1' ) );
		}
	}

	/**
	 * Message for a leaked password that someone is trying to set.
	 */
	private static function new_message(): string {
		return __( 'This password has appeared in a known data breach, so attackers will try it. Please choose a different one.', 'baltoro-secure-my-site' );
	}

	/**
	 * Profile and new-user screens.
	 *
	 * @param \WP_Error $errors Errors.
	 * @param bool      $update Whether an existing user is being changed.
	 * @param object    $user   User data; user_pass is set only when it changes.
	 */
	public function check_profile( $errors, $update, $user ): void {
		unset( $update );
		$this->refuse_new( $errors, $user->user_pass ?? '' );
	}

	/**
	 * Password reset, on wp-login.php and WooCommerce. Also fires when the form is
	 * only shown, with no password posted.
	 *
	 * @param \WP_Error $errors Errors.
	 * @param mixed     $user   User, or an error for a bad reset key.
	 */
	public function check_reset( $errors, $user ): void {
		if ( ! $user instanceof \WP_User ) {
			return;
		}
		foreach ( array( 'pass1', 'password_1' ) as $field ) {
			if ( isset( $_POST[ $field ] ) && is_string( $_POST[ $field ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Core and WooCommerce check the reset key.
				$this->refuse_new( $errors, $_POST[ $field ] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput -- A password must not be changed; it is only hashed.
				return;
			}
		}
	}

	/**
	 * Users created or changed over the REST API. Runs before the endpoint's own
	 * permission check, so people without the right never trigger a request.
	 *
	 * @param mixed            $response Result so far.
	 * @param array            $handler  Route handler.
	 * @param \WP_REST_Request $request  Request.
	 * @return mixed
	 */
	public function check_rest( $response, $handler, $request ) {
		unset( $handler );
		if ( is_wp_error( $response ) || 'GET' === $request->get_method() || 1 !== preg_match( '#^/wp/v2/users(?:/(\d+|me))?/?$#i', (string) $request->get_route(), $m ) ) {
			return $response;
		}
		$password = $request->get_param( 'password' );
		if ( ! is_string( $password ) || '' === $password ) {
			return $response;
		}
		$target  = strtolower( $m[1] ?? '' );
		$allowed = '' === $target ? current_user_can( 'create_users' ) : current_user_can( 'edit_user', 'me' === $target ? get_current_user_id() : (int) $target );
		// Core lets "user 0" edit user 0, so a visitor asking for /me needs ruling out here.
		if ( is_user_logged_in() && $allowed && true === self::is_leaked( $password ) ) {
			return new \WP_Error( 'rest_user_invalid_password', self::new_message(), array( 'status' => 400 ) );
		}
		return $response;
	}

	/**
	 * WooCommerce: My account > Account details.
	 *
	 * @param \WP_Error $errors Errors.
	 * @param object    $user   User data; user_pass is set only when it changes.
	 */
	public function check_account_details( $errors, $user ): void {
		$this->refuse_new( $errors, $user->user_pass ?? '' );
	}

	/**
	 * WooCommerce: the register form on My account.
	 *
	 * @param \WP_Error $errors   Errors.
	 * @param string    $username Username.
	 * @param string    $password Password.
	 * @return \WP_Error
	 */
	public function check_registration( $errors, $username = '', $password = '' ) {
		unset( $username );
		$this->refuse_new( $errors, $password );
		return $errors;
	}

	/**
	 * WooCommerce: an account made at checkout.
	 *
	 * @param array     $data   Posted fields.
	 * @param \WP_Error $errors Errors.
	 */
	public function check_checkout( $data, $errors ): void {
		$this->refuse_new( $errors, is_array( $data ) ? ( $data['account_password'] ?? '' ) : '' );
	}

	/**
	 * Remember which account an application password was accepted for. Those are
	 * long and random, so they are never looked up.
	 *
	 * @param \WP_User $user User.
	 */
	public function note_app_password( $user ): void {
		$this->app_user = $user instanceof \WP_User ? (int) $user->ID : 0;
	}

	/**
	 * After the right password: refuse a leaked one on a browser that has never
	 * logged in to the account, unless a second step follows.
	 *
	 * @param \WP_User|\WP_Error|null $user     Result so far.
	 * @param string                  $username Username or email.
	 * @param string                  $password Password.
	 * @return \WP_User|\WP_Error|null
	 */
	public function check_login( $user, $username = '', $password = '' ) {
		unset( $username );
		$app_user       = $this->app_user;
		$this->app_user = 0;
		if ( ! $user instanceof \WP_User || ! is_string( $password ) || '' === $password || (int) $user->ID === $app_user ) {
			return $user;
		}
		if ( ! self::has_powers( $user ) || ! self::login_leaked( (int) $user->ID, $password ) ) {
			return $user;
		}
		if ( Settings::module_enabled( 'twofa' ) && Account::needs_challenge( $user ) ) {
			return $user;
		}
		// Without login protection no browser is ever remembered, so none could be let in.
		if ( ! Settings::module_enabled( 'login' ) || ( new Protection() )->known_device( (int) $user->ID ) ) {
			return $user;
		}
		return new \WP_Error(
			self::REFUSED,
			sprintf(
				/* translators: %s: address of the password reset page. */
				__( 'This password has appeared in a known data breach, so it can\'t be used to log in on a new device. <a href="%s">Reset your password</a>, or log in on a browser you have used here before.', 'baltoro-secure-my-site' ),
				esc_url( wp_lostpassword_url() )
			)
		);
	}

	/**
	 * Whether an account can do more than read, on any site it belongs to: on a
	 * network, a login on one site opens them all. Customers and subscribers are
	 * not checked at login, only when they choose a password.
	 *
	 * @param \WP_User $user User.
	 */
	private static function has_powers( \WP_User $user ): bool {
		// user_can() also sees powers another plugin grants on the fly.
		if ( self::powerful( (array) $user->allcaps ) || user_can( $user, 'edit_posts' ) || user_can( $user, 'manage_options' ) ) {
			return true;
		}
		if ( ! is_multisite() ) {
			return false;
		}
		if ( is_super_admin( $user->ID ) ) {
			return true;
		}
		foreach ( get_blogs_of_user( $user->ID ) as $site ) {
			$there = new \WP_User( $user->ID, '', (int) $site->userblog_id );
			if ( self::powerful( (array) $there->allcaps ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a set of capabilities goes beyond reading.
	 *
	 * @param array<string,bool> $caps Capabilities.
	 */
	public static function powerful( array $caps ): bool {
		foreach ( array( 'edit_posts', 'upload_files', 'list_users', 'manage_options', 'manage_woocommerce' ) as $cap ) {
			if ( ! empty( $caps[ $cap ] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the password someone just logged in with is leaked. The answer is
	 * kept against the stored password hash, so most logins make no request.
	 *
	 * @param int    $user_id  User ID.
	 * @param string $password Password.
	 */
	private static function login_leaked( int $user_id, string $password ): bool {
		if ( self::flagged( $user_id ) ) {
			return true;
		}
		$print = self::fingerprint( $user_id );
		$clean = explode( '|', (string) get_user_meta( $user_id, self::CLEAN, true ) );
		if ( 2 === count( $clean ) && hash_equals( $print, $clean[0] ) && time() - (int) $clean[1] < self::RECHECK_DAYS * DAY_IN_SECONDS ) {
			return false;
		}
		$leaked = self::is_leaked( $password );
		if ( null === $leaked ) {
			return false;
		}
		if ( ! $leaked ) {
			delete_user_meta( $user_id, self::LEAKED );
			update_user_meta( $user_id, self::CLEAN, $print . '|' . time() );
			return false;
		}
		// A directory or single sign-on plugin may have accepted a password that isn't
		// WordPress's own. A reset here wouldn't change it, so leave that login alone.
		$fresh = get_userdata( $user_id );
		if ( ! $fresh || ! wp_check_password( $password, $fresh->user_pass, $user_id ) ) {
			return false;
		}
		update_user_meta( $user_id, self::LEAKED, $print );
		return true;
	}

	/**
	 * Whether an account's current password is known to be leaked. Changing the
	 * password changes the stored hash, which clears this.
	 *
	 * @param int $user_id User ID.
	 */
	public static function flagged( int $user_id ): bool {
		$saved = (string) get_user_meta( $user_id, self::LEAKED, true );
		return '' !== $saved && hash_equals( self::fingerprint( $user_id ), $saved );
	}

	/**
	 * Accounts whose current password is known to be leaked.
	 *
	 * @return string[] Usernames.
	 */
	public static function flagged_logins(): array {
		$users = get_users(
			array(
				'meta_key'     => self::LEAKED, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Few accounts ever have this key.
				'meta_compare' => 'EXISTS',
				'blog_id'      => Settings::is_network() ? 0 : get_current_blog_id(),
				'fields'       => array( 'ID', 'user_login' ),
				'number'       => 100,
			)
		);
		$names = array();
		foreach ( $users as $user ) {
			if ( self::flagged( (int) $user->ID ) ) {
				$names[] = (string) $user->user_login;
			}
		}
		return $names;
	}

	/**
	 * Keyed fingerprint of an account's stored password hash. Read afresh, because
	 * WordPress may have rehashed the password earlier in this login.
	 *
	 * @param int $user_id User ID.
	 */
	private static function fingerprint( int $user_id ): string {
		$user = get_userdata( $user_id );
		return substr( hash_hmac( 'sha256', $user_id . '|' . ( $user ? (string) $user->user_pass : '' ), wp_salt( 'auth' ) ), 0, 32 );
	}

	/**
	 * Tell a user their password is leaked, until they change it.
	 */
	public function notice(): void {
		if ( ! Page::notice_screen( array( 'dashboard', 'profile' ) ) || ! self::flagged( get_current_user_id() ) ) {
			return;
		}
		printf(
			'<div class="notice notice-error" data-testid="swph-leaked-notice"><p><strong>%1$s</strong> %2$s <a href="%3$s">%4$s</a></p></div>',
			esc_html__( 'Your password has appeared in a known data breach.', 'baltoro-secure-my-site' ),
			esc_html__( 'Attackers try leaked passwords first. Change it here, and anywhere else you use it.', 'baltoro-secure-my-site' ),
			esc_url( self_admin_url( 'profile.php#password' ) ),
			esc_html__( 'Change your password', 'baltoro-secure-my-site' )
		);
	}
}
