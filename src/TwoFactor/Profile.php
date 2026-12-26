<?php
/**
 * Two-factor section on the user profile screen.
 *
 * @package SWPH
 */

namespace SWPH\TwoFactor;

use SWPH\Admin\Help;
use SWPH\Admin\Overlap;
use SWPH\Admin\Page;
use SWPH\Playground;

defined( 'ABSPATH' ) || exit;

/**
 * Lets users set up an authenticator app, email codes and backup codes, and lets
 * admins reset another user's two-factor settings. The QR code is drawn in the
 * browser, so the secret never leaves the site.
 */
final class Profile {

	const NONCE     = 'swph_2fa_profile';
	const NEW_CODES = 'swph_2fa_new_codes_';
	const SCRIPT    = 'swph-qrcode';
	const EMAIL_OK  = 'swph_2fa_email_ok';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( 'show_user_profile', array( $this, 'render' ) );
		add_action( 'edit_user_profile', array( $this, 'render' ) );
		add_action( 'personal_options_update', array( $this, 'guard_email_change' ), 1 );
		add_filter( 'wp_pre_insert_user_data', array( $this, 'guard_email_data' ), 10, 3 );
		add_action( 'user_profile_update_errors', array( $this, 'save' ), 10, 3 );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
		add_action( 'admin_notices', array( $this, 'notice' ) );
		add_action( 'network_admin_notices', array( $this, 'notice' ) );
	}

	/**
	 * Result of checking the "current code" field in this request, per user.
	 *
	 * @var array<int,bool>
	 */
	private $proof = array();

	/**
	 * Whether an email change was refused in this request.
	 *
	 * @var bool
	 */
	private $email_refused = false;

	/**
	 * Load the QR script on the user's own profile.
	 *
	 * @param string $hook Admin page.
	 */
	public function enqueue( $hook ): void {
		if ( 'profile.php' !== $hook ) {
			return;
		}
		wp_enqueue_script( self::SCRIPT, plugins_url( 'assets/js/vendor/qrcode.js', SWPH_FILE ), array(), '1.4.4', true );
		wp_add_inline_script(
			self::SCRIPT,
			'document.addEventListener("DOMContentLoaded",function(){var el=document.getElementById("swph-2fa-qr");if(!el||typeof qrcode!=="function"){return;}var qr=qrcode(0,"M");qr.addData(el.getAttribute("data-uri"));qr.make();el.innerHTML=qr.createSvgTag({cellSize:4,margin:4,scalable:true});});'
		);
	}

	/**
	 * Remind users whose role needs two-factor to set it up.
	 */
	public function notice(): void {
		$user = wp_get_current_user();
		if ( ! Page::notice_screen( array( 'dashboard', 'profile' ) ) ) {
			return;
		}
		if ( $user->exists() && Account::secret_unreadable( $user->ID ) ) {
			echo '<div class="notice notice-error"><p>' . esc_html__( 'Your authenticator app can\'t be checked because the SWPH_GATE_KEY line is missing from wp-config.php. Login codes go to your email until it is restored, or until you set up the app again.', 'baltoro-secure-my-site' ) . '</p></div>';
		}
		if ( ! $user->exists() || ! Account::required( $user ) || Account::enrolled( $user->ID ) ) {
			return;
		}
		$url  = self_admin_url( 'profile.php#swph-2fa' );
		$left = Account::grace_left( $user );
		if ( $left > 0 ) {
			/* translators: %d: days left. */
			$text = sprintf( _n( 'Your account must use two-factor login. Please set it up within %d day.', 'Your account must use two-factor login. Please set it up within %d days.', (int) ceil( $left / DAY_IN_SECONDS ), 'baltoro-secure-my-site' ), (int) ceil( $left / DAY_IN_SECONDS ) );
		} else {
			$text = __( 'Your account must use two-factor login. Until you set up an authenticator app, a login code is emailed to you each time you log in.', 'baltoro-secure-my-site' );
		}
		printf(
			'<div class="notice notice-warning"><p>%s <a href="%s">%s</a></p></div>',
			esc_html( $text ),
			esc_url( $url ),
			esc_html__( 'Set up two-factor login', 'baltoro-secure-my-site' )
		);
	}

	/**
	 * Render the section.
	 *
	 * @param \WP_User $user User being edited.
	 */
	public function render( $user ): void {
		if ( ! $user instanceof \WP_User || ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}
		$self = get_current_user_id() === $user->ID;
		echo Help::heading( 'h2', __( 'Two-factor login by Baltoro Secure My Site', 'baltoro-secure-my-site' ), 'two-factor-authentication', '', 'profile', 'swph-2fa' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		Overlap::login_note();
		wp_nonce_field( self::NONCE . $user->ID, '_swph_2fa_nonce' );

		$new_codes = $self ? get_transient( self::NEW_CODES . $user->ID ) : false;
		if ( is_array( $new_codes ) ) {
			delete_transient( self::NEW_CODES . $user->ID );
			$text = implode( "\n", array_map( 'strval', $new_codes ) );
			echo '<div class="notice notice-warning inline" data-testid="swph-backup-codes"><p><strong>' . esc_html__( 'Your new backup codes. Save them somewhere safe now; they will not be shown again.', 'baltoro-secure-my-site' ) . '</strong></p>';
			echo '<pre class="swph-codes">' . esc_html( $text ) . '</pre>';
			printf(
				'<p><a class="button" href="%1$s" download="%2$s">%3$s</a></p></div>',
				// A data: address keeps the codes in this page; nothing is sent anywhere.
				esc_attr( 'data:text/plain;charset=utf-8,' . rawurlencode( $text . "\n" ) ),
				esc_attr( sanitize_file_name( wp_parse_url( home_url(), PHP_URL_HOST ) . '-backup-codes.txt' ) ),
				esc_html__( 'Download as a text file', 'baltoro-secure-my-site' )
			);
		}

		echo '<table class="form-table" role="presentation">';
		if ( $self ) {
			$this->render_own( $user );
		} else {
			$this->render_other( $user );
		}
		echo '</table>';
	}

	/**
	 * Rows for the user's own profile.
	 *
	 * @param \WP_User $user User.
	 */
	private function render_own( \WP_User $user ): void {
		$has_totp = null !== Account::totp_secret( $user->ID );
		if ( Account::needs_challenge( $user ) ) {
			echo '<tr><th scope="row"><label for="swph_2fa_current">' . esc_html__( 'Current code', 'baltoro-secure-my-site' ) . '</label></th><td>';
			echo '<input type="text" id="swph_2fa_current" name="swph_2fa_current" class="regular-text" autocomplete="one-time-code" />';
			if ( in_array( 'email', Account::methods( $user ), true ) ) {
				echo ' <input type="submit" name="swph_2fa_send" class="button" value="' . esc_attr__( 'Email me a code', 'baltoro-secure-my-site' ) . '" />';
			}
			echo '<p class="description">' . esc_html__( 'Changing anything below, or your email address, needs a current code from your app, a backup code, or a code sent to your email.', 'baltoro-secure-my-site' ) . '</p>';
			echo '</td></tr>';
		}
		echo '<tr><th scope="row">' . esc_html__( 'Authenticator app', 'baltoro-secure-my-site' ) . '</th><td>';
		if ( $has_totp ) {
			echo '<p>' . esc_html__( 'On.', 'baltoro-secure-my-site' ) . '</p>';
			echo '<p><label><input type="checkbox" name="swph_2fa_off" value="1" /> ' . esc_html__( 'Turn off the authenticator app', 'baltoro-secure-my-site' ) . '</label></p>';
		} else {
			$secret = Account::pending_secret( $user->ID );
			$issuer = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
			$uri    = Totp::uri( $secret, $user->user_login, '' !== $issuer ? $issuer : (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
			echo '<p>' . esc_html__( 'Scan this code with an authenticator app such as Google Authenticator, Microsoft Authenticator, 1Password or Bitwarden. Then enter the 6-digit code it shows.', 'baltoro-secure-my-site' ) . '</p>';
			echo '<div id="swph-2fa-qr" class="swph-qr" data-uri="' . esc_attr( $uri ) . '" role="img" aria-label="' . esc_attr__( 'QR code for your authenticator app. If you can\'t scan it, use the key below.', 'baltoro-secure-my-site' ) . '"></div>';
			echo '<p>' . esc_html__( 'Can\'t scan it? Enter this key instead:', 'baltoro-secure-my-site' ) . ' <code class="swph-key" data-testid="swph-2fa-key">' . esc_html( trim( chunk_split( $secret, 4, ' ' ) ) ) . '</code></p>';
			echo '<p><label for="swph_2fa_confirm">' . esc_html__( 'Code from the app', 'baltoro-secure-my-site' ) . '</label><br />';
			echo '<input type="text" id="swph_2fa_confirm" name="swph_2fa_confirm" class="regular-text" inputmode="numeric" autocomplete="one-time-code" data-testid="swph-2fa-confirm" /> ';
			// Same form as the rest of the profile; the button just names what saving does here.
			echo '<input type="submit" name="swph_2fa_turn_on" class="button" value="' . esc_attr__( 'Check code and turn on', 'baltoro-secure-my-site' ) . '" data-testid="swph-2fa-turn-on" /></p>';
		}
		echo '</td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Email codes', 'baltoro-secure-my-site' ) . '</th><td><label>';
		echo '<input type="checkbox" name="swph_2fa_email" value="1" ' . checked( Account::email_enabled( $user->ID ), true, false ) . ' /> ';
		echo esc_html__( 'Let me log in with a code sent to my email address', 'baltoro-secure-my-site' ) . '</label>';
		if ( Playground::is() ) {
			echo '<p class="description">' . esc_html__( 'This demo can\'t send email, so use an authenticator app here.', 'baltoro-secure-my-site' ) . '</p>';
		}
		echo '</td></tr>';

		$left = BackupCodes::remaining( $user->ID );
		echo '<tr><th scope="row">' . esc_html__( 'Backup codes', 'baltoro-secure-my-site' ) . '</th><td>';
		/* translators: %d: number of unused codes. */
		echo '<p>' . esc_html( sprintf( _n( '%d unused code.', '%d unused codes.', $left, 'baltoro-secure-my-site' ), $left ) ) . '</p>';
		echo '<label><input type="checkbox" name="swph_2fa_new_backup" value="1" /> ' . esc_html__( 'Make a new set of backup codes (old ones stop working)', 'baltoro-secure-my-site' ) . '</label>';
		echo '</td></tr>';
	}

	/**
	 * Rows for an admin viewing someone else.
	 *
	 * @param \WP_User $user User.
	 */
	private function render_other( \WP_User $user ): void {
		$parts = array();
		if ( null !== Account::totp_secret( $user->ID ) ) {
			$parts[] = __( 'authenticator app', 'baltoro-secure-my-site' );
		}
		if ( Account::email_enabled( $user->ID ) ) {
			$parts[] = __( 'email codes', 'baltoro-secure-my-site' );
		}
		echo '<tr><th scope="row">' . esc_html__( 'Status', 'baltoro-secure-my-site' ) . '</th><td><p>';
		echo esc_html( $parts ? implode( ', ', $parts ) : __( 'Not set up.', 'baltoro-secure-my-site' ) );
		echo '</p>';
		if ( $parts || BackupCodes::remaining( $user->ID ) ) {
			echo '<label><input type="checkbox" name="swph_2fa_reset" value="1" /> ' . esc_html__( 'Reset this user\'s two-factor login (for a lost phone)', 'baltoro-secure-my-site' ) . '</label>';
		}
		echo '</td></tr>';
	}

	/**
	 * Save changes. Runs inside edit_user(), after core's nonce and capability checks.
	 *
	 * @param \WP_Error $errors Errors.
	 * @param bool      $update Whether this is an update.
	 * @param object    $user   User data, with ID.
	 */
	public function save( $errors, $update = false, $user = null ): void {
		if ( ! $update || ! $errors instanceof \WP_Error || ! is_object( $user ) || empty( $user->ID ) ) {
			return;
		}
		$user_id = (int) $user->ID;
		if ( ! isset( $_POST['_swph_2fa_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_swph_2fa_nonce'] ) ), self::NONCE . $user_id ) ) {
			return;
		}
		if ( ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}

		if ( get_current_user_id() !== $user_id ) {
			if ( ! empty( $_POST['swph_2fa_reset'] ) ) {
				Account::reset( $user_id );
				/**
				 * Fires when an admin resets another user's two-factor login.
				 *
				 * @param int $user_id User reset.
				 * @param int $by      Admin who did it.
				 */
				do_action( 'swph_2fa_reset', $user_id, get_current_user_id() );
			}
			return;
		}

		$account = get_userdata( $user_id );
		if ( ! $account instanceof \WP_User ) {
			return;
		}
		if ( $this->email_refused ) {
			$errors->add( 'swph_2fa_email_change', __( 'Enter a current two-factor code to change your email address.', 'baltoro-secure-my-site' ) );
		}
		if ( ! empty( $_POST['swph_2fa_send'] ) ) {
			if ( in_array( 'email', Account::methods( $account ), true ) && EmailCode::send( $account ) ) {
				$errors->add( 'swph_2fa_sent', __( 'We emailed you a code. Enter it under Two-factor login and save again.', 'baltoro-secure-my-site' ) );
			} else {
				$errors->add( 'swph_2fa_sent', __( 'Please wait a minute before asking for another code.', 'baltoro-secure-my-site' ) );
			}
			return;
		}

		$has_totp = null !== Account::totp_secret( $user_id );
		$confirm  = isset( $_POST['swph_2fa_confirm'] ) ? sanitize_text_field( wp_unslash( $_POST['swph_2fa_confirm'] ) ) : '';
		$turn_off = $has_totp && ! empty( $_POST['swph_2fa_off'] );
		$new_set  = ! empty( $_POST['swph_2fa_new_backup'] );
		$email    = ! empty( $_POST['swph_2fa_email'] );
		$toggle   = Account::email_enabled( $user_id ) !== $email;
		$setup    = ! $has_totp && '' !== $confirm;
		if ( ! $has_totp && '' === $confirm && ! empty( $_POST['swph_2fa_turn_on'] ) ) {
			$errors->add( 'swph_2fa_confirm', __( 'Enter the 6-digit code from your authenticator app, then press the button again.', 'baltoro-secure-my-site' ) );
			return;
		}
		if ( ! $setup && ! $turn_off && ! $new_set && ! $toggle ) {
			return;
		}

		// Once two-factor protects the account, every change to it needs a current
		// code, so a stolen session can't add its own factor or take backup codes.
		if ( Account::needs_challenge( $account ) && ! $this->proved( $account ) ) {
			$errors->add( 'swph_2fa_current', __( 'Enter a current two-factor code to change these settings.', 'baltoro-secure-my-site' ) );
			return;
		}

		$fresh = false;
		if ( $setup ) {
			if ( Account::confirm_totp( $user_id, $confirm ) ) {
				$fresh = 0 === BackupCodes::remaining( $user_id );
			} else {
				$errors->add( 'swph_2fa_confirm', __( 'The authenticator code was not right, so the app was not turned on. Check the time on your phone and try again.', 'baltoro-secure-my-site' ) );
			}
		}
		if ( $turn_off ) {
			Account::remove_totp( $user_id );
		}
		if ( $toggle ) {
			if ( ! $email && null === Account::totp_secret( $user_id ) && Account::required( $account ) ) {
				$errors->add( 'swph_2fa_email', __( 'Your role must use two-factor login, so email codes stay on until you set up an authenticator app.', 'baltoro-secure-my-site' ) );
			} else {
				Account::set_email( $user_id, $email );
				$fresh = $fresh || ( $email && 0 === BackupCodes::remaining( $user_id ) );
			}
		}
		if ( $fresh || $new_set ) {
			set_transient( self::NEW_CODES . $user_id, BackupCodes::generate( $user_id ), 10 * MINUTE_IN_SECONDS );
		}
	}

	/**
	 * Refuse a change of email address without a current code, since email codes
	 * would follow the address. Runs before core sends the confirmation email.
	 *
	 * @param int $user_id User ID.
	 */
	public function guard_email_change( $user_id ): void {
		$account = get_userdata( (int) $user_id );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Core checked the profile nonce before this action.
		if ( ! $account instanceof \WP_User || ! isset( $_POST['email'] ) || ! Account::needs_challenge( $account ) ) {
			return;
		}
		$new = sanitize_email( wp_unslash( $_POST['email'] ) );
		if ( '' === $new || 0 === strcasecmp( $new, (string) $account->user_email ) ) {
			return;
		}
		if ( $this->proved( $account ) ) {
			// Core asks the new address to confirm first; let that later update through.
			update_user_meta(
				$account->ID,
				self::EMAIL_OK,
				array(
					'email'   => strtolower( $new ),
					'expires' => time() + DAY_IN_SECONDS,
				)
			);
			return;
		}
		$_POST['email']      = $account->user_email;
		$this->email_refused = true;
		// phpcs:enable
	}

	/**
	 * Keep a protected user's email address unless the change was proved with a
	 * code. Catches every path that saves users, such as the REST API and shop
	 * account pages, not just the profile screen. Admins editing someone else
	 * are not affected.
	 *
	 * @param array $data    User data about to be saved.
	 * @param bool  $update  Whether this is an update.
	 * @param int   $user_id User ID.
	 */
	public function guard_email_data( $data, $update = false, $user_id = 0 ): array {
		$data = (array) $data;
		if ( ! $update || ! $user_id || get_current_user_id() !== (int) $user_id || empty( $data['user_email'] ) ) {
			return $data;
		}
		$account = get_userdata( (int) $user_id );
		if ( ! $account instanceof \WP_User || 0 === strcasecmp( (string) $data['user_email'], (string) $account->user_email ) || ! Account::needs_challenge( $account ) ) {
			return $data;
		}
		$ok = get_user_meta( $account->ID, self::EMAIL_OK, true );
		if ( is_array( $ok ) && (int) ( $ok['expires'] ?? 0 ) >= time() && hash_equals( (string) ( $ok['email'] ?? '' ), strtolower( (string) $data['user_email'] ) ) ) {
			delete_user_meta( $account->ID, self::EMAIL_OK );
			return $data;
		}
		$data['user_email']  = $account->user_email;
		$this->email_refused = true;
		return $data;
	}

	/**
	 * Whether the posted current code is good. Checked once per request, since a
	 * good code is used up by checking it.
	 *
	 * @param \WP_User $user User.
	 */
	private function proved( \WP_User $user ): bool {
		if ( ! isset( $this->proof[ $user->ID ] ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Core checked the profile nonce.
			$code                     = isset( $_POST['swph_2fa_current'] ) ? sanitize_text_field( wp_unslash( $_POST['swph_2fa_current'] ) ) : '';
			$this->proof[ $user->ID ] = Account::prove( $user, $code );
		}
		return $this->proof[ $user->ID ];
	}
}
