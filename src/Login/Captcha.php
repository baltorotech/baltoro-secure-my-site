<?php
/**
 * Optional CAPTCHA (Cloudflare Turnstile) on WordPress's own public forms.
 *
 * @package SWPH
 */

namespace SWPH\Login;

use SWPH\Admin\CaptchaSettings;
use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Off until the owner adds their own Turnstile keys and passes a test with them.
 * Nothing is loaded from or sent to Cloudflare before that.
 *
 * It only ever adds a step. Login limits, two-factor and approvals work the same
 * with or without it, so when the server can't reach Cloudflare, or Cloudflare
 * stops accepting the secret key, forms work as if the CAPTCHA were off, whether
 * or not the visitor's browser gave an answer, and admins see a notice.
 *
 * Nobody gets locked out for good: the browser that last logged in to the account
 * doesn't need it, and neither do addresses on the "Never lock out" list. SWPH_RECOVERY_MODE or SWPH_DISABLE_CAPTCHA in wp-config.php turns it off.
 *
 * Covered: wp-login.php (log in, register, lost password), wp-signup.php on a
 * network, and visitors' comments. Logins with no page to show it on (XML-RPC,
 * application passwords) and other plugins' forms, such as WooCommerce's, are
 * left to the login limits.
 */
final class Captcha implements Module {

	/**
	 * Error codes, which login protection reads to decide what to count.
	 */
	const MISSING = 'swph_captcha_missing';
	const REFUSED = 'swph_captcha_refused';

	/**
	 * An answer that failed for a reason on the site's or Cloudflare's side.
	 */
	const UNCHECKED = 'swph_captcha_unchecked';

	/**
	 * Forms it can go on.
	 */
	const FORMS = array( 'login', 'register', 'lostpassword', 'comments' );

	/**
	 * Remembers for a day why checks are being let through.
	 */
	const PROBLEM = 'swph_captcha_problem';

	/**
	 * Remembers for a minute whether the server can use Cloudflare, so an outage
	 * doesn't make every request wait for it.
	 */
	const SERVICE     = 'swph_captcha_service';
	const SERVICE_TTL = 60;

	/**
	 * Results in this request. An answer works once, but WordPress can run the
	 * same check twice.
	 *
	 * @var array<string,string>
	 */
	private $results = array();

	/**
	 * Why this login was refused before its password was checked.
	 *
	 * @var \WP_Error|null
	 */
	private $login_error = null;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		( new CaptchaSettings() )->register();
		if ( ! self::active() ) {
			return;
		}
		if ( self::covers( 'login' ) ) {
			add_action( 'login_form', array( $this, 'login_field' ) );
			add_filter( 'login_form_middle', array( $this, 'embedded_login_field' ) );
			add_action( 'wp_authenticate', array( $this, 'before_password' ), PHP_INT_MAX, 2 );
			// After login protection (also 99, registered first), so a lockout is
			// reported as one.
			add_filter( 'authenticate', array( $this, 'check_login' ), 99, 3 );
		}
		if ( self::covers( 'register' ) ) {
			add_action( 'register_form', array( $this, 'register_field' ) );
			add_filter( 'registration_errors', array( $this, 'check_register' ), 99 );
			add_action( 'signup_extra_fields', array( $this, 'signup_field' ) );
			add_action( 'signup_blogform', array( $this, 'signup_field' ) );
			add_filter( 'wpmu_validate_user_signup', array( $this, 'check_signup' ), 99 );
		}
		if ( self::covers( 'lostpassword' ) ) {
			add_action( 'lostpassword_form', array( $this, 'lostpassword_field' ) );
			add_filter( 'lostpassword_errors', array( $this, 'check_lostpassword' ), 99 );
		}
		if ( self::covers( 'comments' ) ) {
			add_filter( 'comment_form_submit_field', array( $this, 'comment_field' ) );
			add_action( 'pre_comment_on_post', array( $this, 'check_comment' ) );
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
				'module_captcha'   => true,
				'captcha_on'       => false,
				'captcha_site_key' => '',
				'captcha_secret'   => '',
				'captcha_forms'    => array( 'login', 'register', 'lostpassword' ),
			)
		);
	}

	/**
	 * Whether the CAPTCHA is on for this request.
	 */
	public static function active(): bool {
		return Settings::get( 'captcha_on', false ) && self::has_keys() && Settings::module_enabled( 'captcha' ) && ! Plugin::in_recovery_mode();
	}

	/**
	 * Whether both keys are saved.
	 */
	public static function has_keys(): bool {
		return '' !== (string) Settings::get( 'captcha_site_key', '' ) && '' !== (string) Settings::get( 'captcha_secret', '' );
	}

	/**
	 * Whether the owner chose a form.
	 *
	 * @param string $form Form.
	 */
	private static function covers( string $form ): bool {
		return in_array( $form, (array) Settings::get( 'captcha_forms', array() ), true );
	}

	/**
	 * Whether Wordfence already uses its own CAPTCHA on wp-login.php's login and
	 * register forms (it has none on a network's wp-signup.php). Ours stays away from those two then, so nobody gets both.
	 */
	public static function wordfence(): bool {
		if ( ! class_exists( 'WordfenceLS\\Controller_CAPTCHA' ) ) {
			return false;
		}
		try {
			$captcha = \WordfenceLS\Controller_CAPTCHA::shared();
			// In its test mode Wordfence only records scores and refuses nobody.
			return $captcha->enabled() && ! ( method_exists( $captcha, 'test_mode' ) && $captcha->test_mode() );
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * Whether Jetpack replaces the comment form with its own, which has no place
	 * for ours.
	 */
	public static function jetpack_comments(): bool {
		return class_exists( 'Jetpack' ) && is_callable( array( 'Jetpack', 'is_module_active' ) ) && \Jetpack::is_module_active( 'comments' );
	}

	/**
	 * Host names an answer may come from.
	 *
	 * @return string[]
	 */
	public static function hosts(): array {
		$hosts = array();
		foreach ( array( home_url(), site_url(), network_home_url() ) as $url ) {
			$hosts[] = (string) wp_parse_url( $url, PHP_URL_HOST );
		}
		/**
		 * Filters the host names a CAPTCHA answer may come from, for sites that
		 * show their login page on more than one domain.
		 *
		 * @since 1.3.0
		 *
		 * @param string[] $hosts Host names, without a scheme or port.
		 */
		return array_values( array_filter( (array) apply_filters( 'swph_captcha_hosts', $hosts ), 'is_string' ) );
	}

	/**
	 * The widget.
	 *
	 * @param string $form  Form, or "test" on the settings page.
	 * @param string $style Inline style for the wrapper.
	 * @param string $theme light or auto.
	 */
	public static function widget( string $form, string $style = '', string $theme = 'light' ): string {
		// Cloudflare's own script, straight from Cloudflare as its terms ask. It changes without a version number.
		wp_enqueue_script(
			'swph-turnstile',
			Turnstile::SCRIPT,
			array(),
			null, // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion
			array(
				'in_footer' => true,
				'strategy'  => 'defer',
			)
		);
		return sprintf(
			'<div class="swph-captcha" style="min-height:65px;%1$s" data-testid="swph-captcha"><div class="cf-turnstile" data-sitekey="%2$s" data-action="%3$s" data-size="flexible" data-theme="%4$s"></div><noscript>%5$s</noscript></div>',
			esc_attr( $style ),
			esc_attr( (string) Settings::get( 'captcha_site_key', '' ) ),
			esc_attr( self::action( $form ) ),
			esc_attr( $theme ),
			esc_html__( 'Turn on JavaScript to complete the check that you are human.', 'baltoro-secure-my-site' )
		);
	}

	/**
	 * The name Cloudflare ties an answer to, so one made for comments can't be
	 * used to log in.
	 *
	 * @param string $form Form.
	 */
	public static function action( string $form ): string {
		return 'swph-' . $form;
	}

	/**
	 * The answer posted with the form.
	 */
	public static function token(): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Core's public forms have no nonce; Cloudflare checks this value.
		return isset( $_POST[ Turnstile::FIELD ] ) && is_string( $_POST[ Turnstile::FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ Turnstile::FIELD ] ) ) : '';
	}

	/**
	 * Print the widget on a wp-login.php form. The form is 270 pixels wide inside
	 * and the widget needs 300, so it uses some of the padding.
	 *
	 * @param string $form Form.
	 */
	private function login_page_field( string $form ): void {
		echo self::widget( $form, 'margin:0 -15px 16px' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in widget().
	}

	/**
	 * On the login form.
	 */
	public function login_field(): void {
		if ( ! self::wordfence() ) {
			$this->login_page_field( 'login' );
		}
	}

	/**
	 * On login forms a theme or block shows on the site's own pages, which also
	 * post to wp-login.php.
	 *
	 * @param string $html Form part.
	 */
	public function embedded_login_field( $html ): string {
		return (string) $html . ( self::wordfence() ? '' : self::widget( 'login', 'margin:0 0 16px', 'auto' ) );
	}

	/**
	 * On the registration form.
	 */
	public function register_field(): void {
		if ( ! self::wordfence() ) {
			$this->login_page_field( 'register' );
		}
	}

	/**
	 * On a network's sign-up form, both steps.
	 */
	public function signup_field(): void {
		// Members adding another site are not checked.
		if ( ! is_user_logged_in() ) {
			echo self::widget( 'register', 'margin:16px 0', 'auto' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in widget().
		}
	}

	/**
	 * On the lost password form.
	 */
	public function lostpassword_field(): void {
		$this->login_page_field( 'lostpassword' );
	}

	/**
	 * Above the comment form's button, for visitors.
	 *
	 * @param string $html Button and hidden fields.
	 */
	public function comment_field( $html ): string {
		if ( is_user_logged_in() || self::jetpack_comments() ) {
			return (string) $html;
		}
		wp_enqueue_script( 'swph-captcha', plugins_url( 'assets/js/captcha.js', SWPH_FILE ), array(), SWPH_VERSION, true );
		return self::widget( 'comments', 'margin:0 0 16px', 'auto' ) . (string) $html;
	}

	/**
	 * Check a login on wp-login.php before anything looks at the password. Without
	 * a good answer the password is dropped, so neither the message nor the time
	 * taken can tell whether it was right.
	 *
	 * @param string $username Username or email.
	 * @param string $password Password, by reference.
	 */
	public function before_password( $username = '', &$password = '' ): void {
		$this->login_error = null;
		if ( ! is_string( $username ) || ! is_string( $password ) || ! $this->login_needs_answer( $username, $password ) ) {
			return;
		}
		$account = ( new Protection() )->find_user( sanitize_user( $username ) );
		if ( (int) apply_filters( 'swph_login_locked', 0, $account ? (int) $account->ID : 0 ) > 0 ) {
			return; // Login protection refuses this one, so don't ask Cloudflare.
		}
		$this->login_error = $this->error( 'login' );
		if ( null !== $this->login_error ) {
			$password = '';
		}
	}

	/**
	 * Whether a login has to come with an answer.
	 *
	 * @param string $username Username or email.
	 * @param string $password Password.
	 */
	private function login_needs_answer( string $username, string $password ): bool {
		return did_action( 'login_init' ) && '' !== $username && '' !== $password
			&& ! self::wordfence() && ! ( new Protection() )->trusted_visitor( sanitize_user( $username ) );
	}

	/**
	 * Refuse a login that came without a good answer.
	 *
	 * Also checks logins on wp-login.php that a plugin starts without
	 * wp_signon(), which before_password() doesn't see.
	 *
	 * @param \WP_User|\WP_Error|null $user     Result so far.
	 * @param string                  $username Username or email.
	 * @param string                  $password Password.
	 * @return \WP_User|\WP_Error|null
	 */
	public function check_login( $user, $username = '', $password = '' ) {
		$error             = $this->login_error;
		$this->login_error = null;
		if ( is_wp_error( $user ) && in_array( 'swph_locked_out', $user->get_error_codes(), true ) ) {
			return $user;
		}
		if ( null === $error && is_string( $username ) && is_string( $password ) && $this->login_needs_answer( $username, $password ) ) {
			$error = $this->error( 'login' );
		}
		return null === $error ? $user : $error;
	}

	/**
	 * Check a registration on wp-login.php.
	 *
	 * @param \WP_Error $errors Errors so far.
	 * @return \WP_Error
	 */
	public function check_register( $errors ) {
		if ( ! did_action( 'login_init' ) || self::wordfence() ) {
			return $errors;
		}
		// Alone, so the form doesn't tell bots which usernames and addresses exist.
		$error = $this->error( 'register' );
		return null === $error ? $errors : $error;
	}

	/**
	 * Check a sign-up on a network. The second step checks the account again, so
	 * going straight to it doesn't help.
	 *
	 * @param array $result Result with an errors key.
	 * @return array
	 */
	public function check_signup( $result ) {
		if ( ! did_action( 'before_signup_header' ) || is_user_logged_in() || ! is_array( $result ) ) {
			return $result;
		}
		$error = $this->error( 'register' );
		if ( null !== $error ) {
			// "generic" is the code wp-signup.php shows above the form.
			$result['errors'] = new \WP_Error( 'generic', $error->get_error_message() );
		}
		return $result;
	}

	/**
	 * Check a lost password request on wp-login.php.
	 *
	 * @param \WP_Error $errors Errors so far.
	 * @return \WP_Error
	 */
	public function check_lostpassword( $errors ) {
		if ( ! did_action( 'login_init' ) ) {
			return $errors;
		}
		// Alone, so the form doesn't tell bots which accounts exist.
		$error = $this->error( 'lostpassword' );
		return null === $error ? $errors : $error;
	}

	/**
	 * Check a visitor's comment before it is stored.
	 */
	public function check_comment(): void {
		if ( is_user_logged_in() || self::jetpack_comments() ) {
			return;
		}
		$error = $this->error( 'comments' );
		if ( null !== $error ) {
			wp_die(
				esc_html( $error->get_error_message() ),
				esc_html__( 'Comment not sent', 'baltoro-secure-my-site' ),
				array(
					'response'  => 403,
					'back_link' => true,
				)
			);
		}
	}

	/**
	 * What is wrong with the posted answer, or null if the visitor may go on.
	 *
	 * @param string $form Form.
	 */
	private function error( string $form ): ?\WP_Error {
		if ( ! isset( $this->results[ $form ] ) ) {
			$this->results[ $form ] = self::result( $form );
			self::note( $this->results[ $form ] );
		}
		switch ( $this->results[ $form ] ) {
			case Turnstile::OK:
			case Turnstile::DOWN:
			case Turnstile::SECRET:
				return null;
			case Turnstile::MISSING:
				// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Names the service in help text; nothing is loaded.
				return new \WP_Error( self::MISSING, __( 'Please complete the check that you are human, then try again. If you don\'t see it, reload the page or allow challenges.cloudflare.com in your browser.', 'baltoro-secure-my-site' ) );
			default:
				return new \WP_Error( Turnstile::BAD === $this->results[ $form ] ? self::REFUSED : self::UNCHECKED, __( 'The check that you are human didn\'t go through. Please try again.', 'baltoro-secure-my-site' ) );
		}
	}

	/**
	 * Check the posted answer.
	 *
	 * When Cloudflare is down, browsers can't get an answer either. So the server
	 * first makes sure, at most once a minute, that it can use Cloudflare, with a
	 * made-up answer. Only that check is remembered. If checking a visitor's own
	 * answer fails, only that request goes through, so flooding the site with junk
	 * answers until one times out doesn't open the forms for everyone.
	 *
	 * @param string $form Form.
	 */
	private static function result( string $form ): string {
		$secret = (string) Settings::get( 'captcha_secret', '' );
		$key    = self::key( self::SERVICE );
		$known  = get_site_transient( $key );
		if ( false === $known ) {
			// Stored first, so many requests at once don't all ask.
			set_site_transient( $key, Turnstile::OK, self::SERVICE_TTL );
			$known = Turnstile::check( 'service-check', $secret, self::action( $form ), self::hosts() );
			if ( in_array( $known, array( Turnstile::DOWN, Turnstile::SECRET ), true ) ) {
				set_site_transient( $key, $known, self::SERVICE_TTL );
			}
		}
		if ( in_array( $known, array( Turnstile::DOWN, Turnstile::SECRET ), true ) ) {
			return $known;
		}
		return Turnstile::check( self::token(), $secret, self::action( $form ), self::hosts() );
	}

	/**
	 * Transient name. Per site on a network where each site has its own keys, so
	 * one site's broken key doesn't open another's forms.
	 *
	 * @param string $name PROBLEM or SERVICE.
	 */
	public static function key( string $name ): string {
		return $name . ( is_multisite() && ! Settings::is_network() ? '_' . get_current_blog_id() : '' );
	}

	/**
	 * Forget what earlier checks found, when the keys change or it is turned on or off.
	 */
	public static function forget(): void {
		delete_site_transient( self::key( self::PROBLEM ) );
		delete_site_transient( self::key( self::SERVICE ) );
	}

	/**
	 * Keep a problem for the admin notice, and forget it once a check works.
	 *
	 * @param string $result Result of a check.
	 */
	private static function note( string $result ): void {
		$known = get_site_transient( self::key( self::PROBLEM ) );
		if ( Turnstile::OK === $result ) {
			if ( false !== $known ) {
				delete_site_transient( self::key( self::PROBLEM ) );
			}
			return;
		}
		// Written once per problem, so a flood of bad requests isn't a flood of writes.
		if ( in_array( $result, array( Turnstile::DOWN, Turnstile::SECRET, Turnstile::HOST, Turnstile::ODD ), true ) && $known !== $result ) {
			set_site_transient( self::key( self::PROBLEM ), $result, DAY_IN_SECONDS );
		}
	}
}
