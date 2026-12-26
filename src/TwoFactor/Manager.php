<?php
/**
 * Adds a second step to logging in.
 *
 * @package SWPH
 */

namespace SWPH\TwoFactor;

use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * How it works:
 *
 * 1. On the authenticate filter, after the password and lockout checks, a user who
 *    needs a second step is marked as pending. Over XML-RPC, REST and AJAX there is
 *    no page to ask for a code, so a password alone is refused there; application
 *    passwords still work.
 * 2. While pending, WordPress still creates the session but the auth cookies are
 *    never sent, and on wp_login (first, before other plugins) the session is
 *    destroyed. The browser gets a short-lived cookie naming a one-time login
 *    token instead and is sent to wp-login.php?action=swph_2fa.
 * 3. That page asks for a code. A good code sets the real auth cookies and fires
 *    wp_login again, so other plugins see a normal login. Wrong codes count as
 *    failed logins for the lockout rules.
 *
 * Logins that set cookies without calling authenticate, such as some single
 * sign-on plugins, are not covered.
 */
final class Manager implements Module {

	const STATE  = 'swph_2fa_login';
	const ACTION = 'swph_2fa';
	const TTL    = 600;
	const TRIES  = 5;
	const MAX    = 3;

	/**
	 * User waiting for the second step in this request.
	 *
	 * @var int
	 */
	private $pending = 0;

	/**
	 * Session token WordPress made for the pending user, to destroy.
	 *
	 * @var string
	 */
	private $token = '';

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
		if ( ! Settings::module_enabled( 'twofa' ) ) {
			return;
		}
		// Start the grace clock as soon as two-factor is on, not at someone's first login.
		Account::since();
		// The profile section stays in recovery mode, so a locked-out admin can reset things.
		( new Profile() )->register();
		( new UsersColumn() )->register();
		if ( Plugin::in_recovery_mode() ) {
			return;
		}
		add_action( 'application_password_did_authenticate', array( $this, 'note_app_password' ), 10, 1 );
		add_filter( 'authenticate', array( $this, 'authenticate' ), 100, 1 );
		add_action( 'set_logged_in_cookie', array( $this, 'capture_token' ), 10, 6 );
		add_filter( 'send_auth_cookies', array( $this, 'send_auth_cookies' ), PHP_INT_MAX );
		add_action( 'wp_login', array( $this, 'start_challenge' ), 0, 2 );
		add_action( 'login_form_' . self::ACTION, array( $this, 'challenge_page' ) );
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
				'module_twofa'     => true,
				'twofa_roles'      => array( 'administrator' ),
				'twofa_grace_days' => 7,
			)
		);
	}

	/**
	 * Mark users who need a second step, or refuse them where there's no page to
	 * ask for one.
	 *
	 * @param \WP_User|\WP_Error|null $user Result so far.
	 * @return \WP_User|\WP_Error|null
	 */
	public function authenticate( $user ) {
		// One XML-RPC multicall can log in several times, so an application password
		// only counts for the account and the login it was checked for.
		$app_user       = $this->app_user;
		$this->app_user = 0;
		if ( ! $user instanceof \WP_User || ! Account::needs_challenge( $user ) ) {
			return $user;
		}
		if ( $app_user && $app_user === (int) $user->ID ) {
			return $user;
		}
		if ( $this->no_login_page() ) {
			return new \WP_Error(
				'swph_2fa_required',
				__( 'This account uses two-factor login. Log in on the login page, or use an application password here.', 'baltoro-secure-my-site' )
			);
		}
		// A login page's password check before it sends the form: never skip
		// here (a trusted-device check would use up the device's token on a
		// login that hasn't happened yet). The form itself asks for the code.
		if ( wp_doing_ajax() ) {
			$this->pending = (int) $user->ID;
			return $user;
		}
		/**
		 * Filters whether this login may skip the second step, for example on
		 * a device the user chose to trust. Runs only for a user who passed the
		 * password and lockout checks and would otherwise be asked for a code.
		 * Return true only after checking something the user's own browser holds.
		 *
		 * @since 1.1.3
		 *
		 * @param bool     $skip Whether to skip. Default false.
		 * @param \WP_User $user The user logging in.
		 */
		if ( true === apply_filters( 'swph_2fa_skip', false, $user ) ) {
			/**
			 * Fires when the second step was skipped by the swph_2fa_skip filter.
			 *
			 * @since 1.1.3
			 *
			 * @param \WP_User $user The user logging in.
			 */
			do_action( 'swph_2fa_skipped', $user );
			return $user;
		}
		$this->pending = (int) $user->ID;
		return $user;
	}

	/**
	 * Remember which account an application password was accepted for.
	 *
	 * @param \WP_User $user User.
	 */
	public function note_app_password( $user ): void {
		$this->app_user = $user instanceof \WP_User ? (int) $user->ID : 0;
	}

	/**
	 * Keep the session token WordPress makes for a pending user.
	 *
	 * @param string $cookie     Cookie value.
	 * @param int    $expire     Expiry.
	 * @param int    $expiration Expiration.
	 * @param int    $user_id    User ID.
	 * @param string $scheme     Scheme.
	 * @param string $token      Session token.
	 */
	public function capture_token( $cookie, $expire, $expiration, $user_id, $scheme = '', $token = '' ): void {
		unset( $cookie, $expire, $expiration, $scheme );
		if ( $this->pending && (int) $user_id === $this->pending ) {
			$this->token = (string) $token;
		}
	}

	/**
	 * Don't send auth cookies before the second step.
	 *
	 * @param bool $send Whether to send them.
	 */
	public function send_auth_cookies( $send ): bool {
		return $this->pending ? false : (bool) $send;
	}

	/**
	 * After the password step, end the session and send the browser to the code page.
	 *
	 * @param string        $login Username.
	 * @param \WP_User|null $user  User.
	 */
	public function start_challenge( $login, $user = null ): void {
		unset( $login );
		if ( ! $this->pending || ! $user instanceof \WP_User || (int) $user->ID !== $this->pending ) {
			return;
		}
		if ( '' !== $this->token ) {
			\WP_Session_Tokens::get_instance( $user->ID )->destroy( $this->token );
		}
		wp_set_current_user( 0 );

		$token = wp_generate_password( 32, false );
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- Core's login form has no nonce; these only shape the redirect.
		$redirect = isset( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : '';
		$remember = ! empty( $_POST['rememberme'] );
		// phpcs:enable
		$hash = $this->hash( $token );
		$this->save_state(
			$user->ID,
			$hash,
			array(
				'hash'     => $hash,
				'expires'  => time() + self::TTL,
				'tries'    => 0,
				'remember' => $remember,
				'redirect' => $redirect,
			)
		);
		$this->set_cookie( $user->ID . '|' . $token, time() + self::TTL );

		$methods = Account::methods( $user );
		if ( 'email' === ( $methods[0] ?? '' ) ) {
			EmailCode::send( $user );
		}
		wp_safe_redirect( site_url( 'wp-login.php?action=' . self::ACTION, 'login' ) );
		exit;
	}

	/**
	 * The code page on wp-login.php.
	 */
	public function challenge_page(): void {
		nocache_headers();
		$login = $this->current_login();
		if ( null === $login ) {
			$this->clear_cookie();
			$this->render_expired();
			exit;
		}
		list( $user, $state ) = $login;
		$methods              = Account::methods( $user );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Choosing which form to show.
		$method = isset( $_REQUEST['method'] ) ? sanitize_key( wp_unslash( $_REQUEST['method'] ) ) : ( $methods[0] ?? 'email' );
		if ( ! in_array( $method, $methods, true ) ) {
			$method = $methods[0] ?? 'email';
		}
		$error   = '';
		$message = '';
		// A plain link only picks which form to show. Codes are emailed only from the
		// form's POST, which carries the login token.
		$is_post = 'POST' === strtoupper( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' );

		if ( $is_post ) {
			$result = $this->handle_post( $user, $state, $method );
			if ( true === $result ) {
				$this->finish( $user, $state, $method );
			}
			if ( is_array( $result ) ) {
				list( $error, $message ) = $result;
			}
			if ( null === $this->current_login() ) {
				$this->clear_cookie();
				$this->render_expired( $error );
				exit;
			}
		}
		$this->render_form( $user, $method, $methods, $error, $message );
		exit;
	}

	/**
	 * Check a posted code.
	 *
	 * @param \WP_User $user   User.
	 * @param array    $state  Login state.
	 * @param string   $method Method.
	 * @return true|array{0:string,1:string} True on success, else error and info message.
	 */
	private function handle_post( \WP_User $user, array $state, string $method ) {
		$posted = isset( $_POST['swph_token'] ) ? sanitize_text_field( wp_unslash( $_POST['swph_token'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The login token is the nonce.
		if ( ! hash_equals( $this->hash( $posted ), (string) $state['hash'] ) ) {
			return array( __( 'Your login could not be checked. Please try again.', 'baltoro-secure-my-site' ), '' );
		}

		$locked = (int) apply_filters( 'swph_login_locked', 0, $user->ID );
		if ( $locked > 0 ) {
			$this->save_state( $user->ID, (string) $state['hash'], null );
			/* translators: %d: minutes until the lockout ends. */
			return array( sprintf( __( 'Too many failed login attempts. Please try again in %d minutes.', 'baltoro-secure-my-site' ), (int) ceil( $locked / MINUTE_IN_SECONDS ) ), '' );
		}

		if ( 'email' === $method && ! empty( $_POST['swph_resend'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked above.
			return EmailCode::send( $user )
				? array( '', __( 'A new code is on its way.', 'baltoro-secure-my-site' ) )
				: array( __( 'Please wait a minute before asking for another code.', 'baltoro-secure-my-site' ), '' );
		}

		// Counted before checking, atomically, so parallel guesses can't share one try.
		if ( ! Account::code_attempt( $user->ID ) ) {
			$this->save_state( $user->ID, (string) $state['hash'], null );
			return array( __( 'Too many wrong codes. Please wait 15 minutes and log in again.', 'baltoro-secure-my-site' ), '' );
		}

		$code = isset( $_POST['swph_code'] ) ? sanitize_text_field( wp_unslash( $_POST['swph_code'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked above.
		$ok   = false;
		if ( 'totp' === $method ) {
			$ok = Account::verify_totp( $user->ID, $code );
		} elseif ( 'email' === $method ) {
			$ok = EmailCode::verify( $user->ID, $code );
		} elseif ( 'backup' === $method ) {
			$ok = BackupCodes::consume( $user->ID, $code );
		}
		if ( $ok ) {
			return true;
		}

		$state['tries'] = (int) $state['tries'] + 1;
		unset( $state['token'] );
		$this->save_state( $user->ID, (string) $state['hash'], $state['tries'] >= self::TRIES ? null : $state );
		/** This action is documented in wp-includes/user.php */
		do_action( 'wp_login_failed', $user->user_login, new \WP_Error( 'swph_2fa_invalid', 'Invalid two-factor code.' ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.
		return array( __( 'That code is not right. Please try again.', 'baltoro-secure-my-site' ), '' );
	}

	/**
	 * Log the user in for real and leave the code page.
	 *
	 * @param \WP_User $user   User.
	 * @param array    $state  Login state.
	 * @param string   $method Method used.
	 */
	private function finish( \WP_User $user, array $state, string $method ): void {
		$this->save_state( $user->ID, (string) $state['hash'], null );
		delete_user_meta( $user->ID, EmailCode::META );
		Account::clear_attempts( $user->ID );
		/**
		 * Fires when a second step succeeds, before the user is logged in.
		 *
		 * @param \WP_User $user   User.
		 * @param string   $method totp, email or backup.
		 */
		do_action( 'swph_2fa_passed', $user, $method );
		$this->clear_cookie();
		wp_set_auth_cookie( $user->ID, ! empty( $state['remember'] ) );
		wp_set_current_user( $user->ID );
		/** This action is documented in wp-includes/user.php */
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.

		$requested = (string) ( $state['redirect'] ?? '' );
		$default   = $user->has_cap( 'read' ) ? admin_url() : home_url();
		/** This filter is documented in wp-login.php */
		$redirect = apply_filters( 'login_redirect', '' !== $requested ? $requested : $default, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.
		wp_safe_redirect( $redirect ? $redirect : $default );
		exit;
	}

	/**
	 * The pending login named by this browser's cookie, if still valid.
	 *
	 * @return array{0:\WP_User,1:array}|null
	 */
	private function current_login(): ?array {
		$name = $this->cookie_name();
		if ( empty( $_COOKIE[ $name ] ) ) {
			return null;
		}
		$parts = explode( '|', sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) ), 2 );
		if ( 2 !== count( $parts ) ) {
			return null;
		}
		$user = get_user_by( 'id', (int) $parts[0] );
		if ( ! $user instanceof \WP_User ) {
			return null;
		}
		$hash   = $this->hash( $parts[1] );
		$states = $this->states( $user->ID );
		$state  = $states[ substr( $hash, 0, 16 ) ] ?? null;
		if ( ! is_array( $state ) || empty( $state['hash'] ) || ! hash_equals( (string) $state['hash'], $hash ) ) {
			return null;
		}
		$state['token'] = $parts[1];
		return array( $user, $state );
	}

	/**
	 * A user's pending logins that haven't expired, keyed by the start of their hash.
	 * Several can be open at once, so a new login elsewhere doesn't cancel this one.
	 *
	 * @param int $user_id User ID.
	 */
	private function states( int $user_id ): array {
		$states = get_user_meta( $user_id, self::STATE, true );
		$live   = array();
		foreach ( is_array( $states ) ? $states : array() as $key => $state ) {
			if ( is_array( $state ) && (int) ( $state['expires'] ?? 0 ) >= time() && (int) ( $state['tries'] ?? 0 ) < self::TRIES ) {
				$live[ $key ] = $state;
			}
		}
		return $live;
	}

	/**
	 * Add, update or (with null) remove one pending login. Keeps the newest few.
	 *
	 * @param int        $user_id User ID.
	 * @param string     $hash    Token hash.
	 * @param array|null $state   State, or null to remove.
	 */
	private function save_state( int $user_id, string $hash, ?array $state ): void {
		$states = $this->states( $user_id );
		$key    = substr( $hash, 0, 16 );
		unset( $states[ $key ] );
		if ( null !== $state ) {
			$states[ $key ] = $state;
			$states         = array_slice( $states, -self::MAX, null, true );
		}
		if ( $states ) {
			update_user_meta( $user_id, self::STATE, $states );
		} else {
			delete_user_meta( $user_id, self::STATE );
		}
	}

	/**
	 * Whether this request has no login page to show a code form on.
	 */
	private function no_login_page(): bool {
		return ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST )
			|| ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			|| ( wp_doing_ajax() && ! $this->login_precheck() )
			|| ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * Whether this AJAX request is a login page checking the password before it
	 * sends the form. Wordfence's login security does this whenever its CAPTCHA,
	 * two-factor login or passkeys are on, and shows any error we return, so
	 * refusing it would lock our two-factor users out. The request is treated
	 * like the login page: the user is marked pending and no login cookie can
	 * go out, so the code is asked for when the form itself is sent.
	 */
	private function login_precheck(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only names the request; nothing is changed.
		$action = isset( $_POST['action'] ) && is_string( $_POST['action'] ) ? sanitize_key( wp_unslash( $_POST['action'] ) ) : '';
		$known  = 'wordfence_ls_authenticate' === $action && class_exists( 'WordfenceLS\\Controller_WordfenceLS', false );
		/**
		 * Filters whether an AJAX request is a login form's password check that
		 * runs before the form is sent. Such a request must never set login
		 * cookies itself; ours are held back until the code step either way.
		 *
		 * @since 1.2.0
		 *
		 * @param bool   $precheck Whether it is. True for Wordfence's check.
		 * @param string $action   The AJAX action.
		 */
		return true === apply_filters( 'swph_2fa_login_precheck', $known, $action );
	}

	/**
	 * Keyed hash of a login token.
	 *
	 * @param string $token Token.
	 */
	private function hash( string $token ): string {
		return hash_hmac( 'sha256', $token, wp_salt( 'auth' ) );
	}

	/**
	 * Cookie that names the pending login.
	 */
	private function cookie_name(): string {
		return 'swph_2fa_' . ( defined( 'COOKIEHASH' ) ? COOKIEHASH : md5( site_url() ) );
	}

	/**
	 * Set the pending-login cookie.
	 *
	 * @param string $value   Value.
	 * @param int    $expires Expiry time.
	 */
	private function set_cookie( string $value, int $expires ): void {
		if ( headers_sent() ) {
			return;
		}
		setcookie(
			$this->cookie_name(),
			$value,
			array(
				'expires'  => $expires,
				'path'     => defined( 'SITECOOKIEPATH' ) && SITECOOKIEPATH ? SITECOOKIEPATH : '/',
				'domain'   => defined( 'COOKIE_DOMAIN' ) ? (string) COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
		$_COOKIE[ $this->cookie_name() ] = $value;
	}

	/**
	 * Remove the pending-login cookie.
	 */
	private function clear_cookie(): void {
		$this->set_cookie( '', time() - YEAR_IN_SECONDS );
		unset( $_COOKIE[ $this->cookie_name() ] );
	}

	/**
	 * Page shown when the pending login has expired or was used up.
	 *
	 * @param string $error Optional reason.
	 */
	private function render_expired( string $error = '' ): void {
		$errors = new \WP_Error( 'swph_2fa_expired', '' !== $error ? $error : __( 'Your login has expired. Please log in again.', 'baltoro-secure-my-site' ) );
		login_header( __( 'Log in', 'baltoro-secure-my-site' ), '', $errors );
		printf( '<p id="nav"><a href="%s">%s</a></p>', esc_url( wp_login_url() ), esc_html__( 'Back to the login page', 'baltoro-secure-my-site' ) );
		login_footer();
	}

	/**
	 * The code form.
	 *
	 * @param \WP_User $user    User.
	 * @param string   $method  Method shown.
	 * @param string[] $methods All methods.
	 * @param string   $error   Error.
	 * @param string   $message Info message.
	 */
	private function render_form( \WP_User $user, string $method, array $methods, string $error, string $message ): void {
		$login  = $this->current_login();
		$token  = $login ? (string) $login[1]['token'] : '';
		$errors = new \WP_Error();
		if ( '' !== $error ) {
			$errors->add( 'swph_2fa', $error );
		}
		if ( '' !== $message ) {
			$errors->add( 'swph_2fa_info', $message, 'message' );
		}
		$labels = array(
			'totp'   => __( 'Enter the 6-digit code from your authenticator app.', 'baltoro-secure-my-site' ),
			'email'  => EmailCode::pending( $user->ID )
				/* translators: %s: email address with most of it hidden. */
				? sprintf( __( 'We emailed a 6-digit code to %s. Enter it below.', 'baltoro-secure-my-site' ), $this->mask_email( $user->user_email ) )
				/* translators: %s: email address with most of it hidden. */
				: sprintf( __( 'Press "Send a code" to get a 6-digit code at %s, then enter it below.', 'baltoro-secure-my-site' ), $this->mask_email( $user->user_email ) ),
			'backup' => __( 'Enter one of your backup codes. Each code works once.', 'baltoro-secure-my-site' ),
		);
		$switch = array(
			'totp'   => __( 'Use your authenticator app', 'baltoro-secure-my-site' ),
			'email'  => __( 'Email me a code', 'baltoro-secure-my-site' ),
			'backup' => __( 'Use a backup code', 'baltoro-secure-my-site' ),
		);
		$action = site_url( 'wp-login.php?action=' . self::ACTION . '&method=' . $method, 'login_post' );

		// Core's login stylesheet does the rest; this only sizes the code field.
		wp_add_inline_style( 'login', '.swph-2fa-form .swph-code{font-size:24px;letter-spacing:.25em;text-align:center;font-variant-numeric:tabular-nums}.swph-2fa-form .swph-2fa-intro{margin-bottom:16px}' );
		login_header( __( 'Two-factor login', 'baltoro-secure-my-site' ), '', $errors );
		?>
		<form name="swph_2fa" id="loginform" class="swph-2fa-form" action="<?php echo esc_url( $action ); ?>" method="post" autocomplete="off" data-testid="swph-2fa-form" data-method="<?php echo esc_attr( $method ); ?>">
			<p class="swph-2fa-intro" id="swph_code_help"><?php echo esc_html( $labels[ $method ] ?? $labels['email'] ); ?></p>
			<p>
				<label for="swph_code"><?php echo 'backup' === $method ? esc_html__( 'Backup code', 'baltoro-secure-my-site' ) : esc_html__( '6-digit code', 'baltoro-secure-my-site' ); ?></label>
				<input type="text" name="swph_code" id="swph_code" class="input swph-code" value="" size="20" autofocus aria-describedby="swph_code_help" data-testid="swph-2fa-code"
					<?php echo 'backup' === $method ? 'autocomplete="off" spellcheck="false" autocapitalize="off"' : 'inputmode="numeric" pattern="[0-9 ]*" autocomplete="one-time-code"'; ?> />
			</p>
			<input type="hidden" name="swph_token" value="<?php echo esc_attr( $token ); ?>" />
			<?php
			/**
			 * Fires inside the two-factor form, before the buttons.
			 *
			 * @since 1.1.3
			 *
			 * @param \WP_User $user   The user logging in.
			 * @param string   $method totp, email or backup.
			 */
			do_action( 'swph_2fa_form_fields', $user, $method );
			?>
			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Log in', 'baltoro-secure-my-site' ); ?>" />
				<?php if ( 'email' === $method ) : ?>
					<input type="submit" name="swph_resend" class="button button-large" value="<?php echo EmailCode::pending( $user->ID ) ? esc_attr__( 'Send a new code', 'baltoro-secure-my-site' ) : esc_attr__( 'Send a code', 'baltoro-secure-my-site' ); ?>" formnovalidate />
				<?php endif; ?>
			</p>
		</form>
		<?php if ( count( $methods ) > 1 ) : ?>
			<p id="nav">
				<?php
				$links = array();
				foreach ( $methods as $other ) {
					if ( $other === $method ) {
						continue;
					}
					$url     = site_url( 'wp-login.php?action=' . self::ACTION . '&method=' . $other, 'login' );
					$links[] = sprintf( '<a href="%s">%s</a>', esc_url( $url ), esc_html( $switch[ $other ] ) );
				}
				echo wp_kses( implode( ' | ', $links ), array( 'a' => array( 'href' => array() ) ) );
				?>
			</p>
		<?php endif; ?>
		<?php
		login_footer( 'swph_code' );
	}

	/**
	 * Hide most of an email address: "al***@example.com".
	 *
	 * @param string $email Email.
	 */
	private function mask_email( string $email ): string {
		$at = strpos( $email, '@' );
		if ( false === $at ) {
			return '***';
		}
		return substr( $email, 0, min( 2, $at ) ) . '***' . substr( $email, $at );
	}
}
