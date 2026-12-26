<?php
/**
 * The CAPTCHA section on Baltoro Security > Settings.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Login\Captcha;
use SWPH\Login\Protection;
use SWPH\Login\Turnstile;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Two steps: save the keys, then pass a check with them. The CAPTCHA turns on
 * only when Cloudflare confirms that check, so wrong keys can't lock anyone out.
 * New keys turn it off until they pass too.
 */
final class CaptchaSettings {

	/**
	 * Form action.
	 */
	const ACTION = 'swph_captcha';

	/**
	 * Name Cloudflare ties the test's answer to.
	 */
	const TEST = 'test';

	/**
	 * Where owners make their keys.
	 */
	const DASHBOARD = 'https://dash.cloudflare.com/?to=/:account/turnstile'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- A link for the admin; nothing is loaded.

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'save' ) );
		add_action( 'admin_notices', array( __CLASS__, 'problem_notice' ) );
		add_action( 'network_admin_notices', array( __CLASS__, 'problem_notice' ) );
	}

	/**
	 * Names of the forms.
	 *
	 * @return array<string,string>
	 */
	private static function forms(): array {
		return array(
			'login'        => __( 'Log in', 'baltoro-secure-my-site' ),
			'register'     => __( 'Register', 'baltoro-secure-my-site' ),
			'lostpassword' => __( 'Lost password', 'baltoro-secure-my-site' ),
			'comments'     => __( 'Comments by visitors who are not logged in', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * The section.
	 */
	public static function render(): void {
		$on    = (bool) Settings::get( 'captcha_on', false );
		$ready = Captcha::has_keys();
		$state = $on && $ready ? ( Captcha::active() ? 'on' : 'paused' ) : ( $ready ? 'untested' : 'off' );

		echo Help::heading( 'h2', __( 'CAPTCHA', 'baltoro-secure-my-site' ), 'login-captcha', '', 'settings', 'swph-captcha' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::heading().
		echo '<div data-testid="swph-captcha-settings" data-state="' . esc_attr( $state ) . '">';
		echo '<p class="description">' . esc_html__( 'Asks visitors to prove they are human before they log in, register, reset a password or comment. It uses Cloudflare Turnstile, which is free and rarely shows a puzzle. Off until you add your own keys.', 'baltoro-secure-my-site' ) . '</p>';
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Names the service and links to its policy; nothing is loaded.
		echo '<p class="description">' . esc_html__( 'Those forms then load a script from Cloudflare (challenges.cloudflare.com), which sees the visitor\'s IP address and browser details. Mention it in your privacy policy.', 'baltoro-secure-my-site' ) . ' <a href="https://www.cloudflare.com/turnstile-privacy-policy/" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Turnstile privacy policy', 'baltoro-secure-my-site' ) . '</a></p>';

		if ( 'paused' === $state ) {
			$why = Plugin::in_recovery_mode() ? 'SWPH_RECOVERY_MODE' : 'SWPH_DISABLE_CAPTCHA';
			/* translators: %s: constant name. */
			echo '<div class="notice notice-warning inline"><p>' . esc_html( sprintf( __( 'Paused by %s in wp-config.php. Remove that line to use the CAPTCHA again.', 'baltoro-secure-my-site' ), $why ) ) . '</p></div>';
		}
		if ( $ready ) {
			self::render_switch( $on );
		}
		self::render_keys( $ready );
		echo '</div>';
	}

	/**
	 * Start a form.
	 *
	 * @param string $id Form id.
	 */
	private static function open_form( string $id ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="' . esc_attr( $id ) . '"><input type="hidden" name="action" value="' . esc_attr( self::ACTION ) . '" />';
		wp_nonce_field( self::ACTION, '_wpnonce', true );
		echo '<table class="form-table" role="presentation">';
	}

	/**
	 * Which forms, and the test or the off button.
	 *
	 * @param bool $on Whether it is on.
	 */
	private static function render_switch( bool $on ): void {
		self::open_form( 'swph-captcha-switch' );
		echo '<tr><th scope="row">' . esc_html__( 'Status', 'baltoro-secure-my-site' ) . '</th><td><span class="swph-pill swph-pill--' . ( $on ? 'pass' : 'warn' ) . '">' . ( $on ? esc_html__( 'On', 'baltoro-secure-my-site' ) : esc_html__( 'Off until the keys are tested', 'baltoro-secure-my-site' ) ) . '</span></td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Show it on', 'baltoro-secure-my-site' ) . '</th><td><fieldset><legend class="screen-reader-text">' . esc_html__( 'Show it on', 'baltoro-secure-my-site' ) . '</legend>';
		$chosen = (array) Settings::get( 'captcha_forms', array() );
		foreach ( self::forms() as $form => $label ) {
			printf( '<label><input type="checkbox" name="swph_captcha_forms[]" value="%1$s" %2$s /> %3$s</label><br />', esc_attr( $form ), checked( in_array( $form, $chosen, true ), true, false ), esc_html( $label ) );
		}
		echo '<p class="description">' . esc_html__( 'If you choose comments, check that it appears under a post. A theme with its own comment form may not show it, and then visitors can\'t comment.', 'baltoro-secure-my-site' ) . '</p>';
		if ( Captcha::wordfence() ) {
			echo '<p class="description">' . esc_html__( 'Wordfence already shows its own CAPTCHA when people log in and register, so this one stays off WordPress\'s login and register forms.', 'baltoro-secure-my-site' ) . '</p>';
		}
		if ( Captcha::jetpack_comments() ) {
			echo '<p class="description">' . esc_html__( 'Jetpack replaces the comment form with its own, so this can\'t be shown there.', 'baltoro-secure-my-site' ) . '</p>';
		}
		echo '<p class="description">' . esc_html__( 'The browser that last logged in to an account, and the addresses under "Never lock out", can log in without it. Other plugins\' forms, such as WooCommerce\'s, don\'t show it.', 'baltoro-secure-my-site' ) . '</p>';
		echo '</fieldset></td></tr>';

		if ( ! $on ) {
			echo '<tr><th scope="row">' . esc_html__( 'Test the keys', 'baltoro-secure-my-site' ) . '</th><td>';
			echo Captcha::widget( self::TEST, 'max-width:300px' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in widget().
			echo '<p class="description">' . esc_html__( 'Wait for the check above to show success, then press the button. If it shows an error, the site key is wrong or this site\'s domain is missing from the widget in Cloudflare.', 'baltoro-secure-my-site' ) . '</p></td></tr>';
		}
		echo '</table><p class="submit">';
		if ( $on ) {
			printf( '<button type="submit" name="swph_captcha_do" value="forms" class="button button-primary" data-testid="swph-captcha-forms">%1$s</button> <button type="submit" name="swph_captcha_do" value="off" class="button" data-testid="swph-captcha-off">%2$s</button>', esc_html__( 'Save', 'baltoro-secure-my-site' ), esc_html__( 'Turn off the CAPTCHA', 'baltoro-secure-my-site' ) );
		} else {
			printf( '<button type="submit" name="swph_captcha_do" value="on" class="button button-primary" data-testid="swph-captcha-on">%s</button>', esc_html__( 'Test and turn on', 'baltoro-secure-my-site' ) );
		}
		echo '</p></form>';
	}

	/**
	 * The keys. The secret one is never shown again.
	 *
	 * @param bool $saved Whether keys are saved.
	 */
	private static function render_keys( bool $saved ): void {
		self::open_form( 'swph-captcha-keys' );
		printf(
			'<tr><th scope="row"><label for="swph-captcha-site-key">%1$s</label></th><td><input type="text" id="swph-captcha-site-key" name="swph_captcha_site_key" class="regular-text code" value="%2$s" autocomplete="off" spellcheck="false" required /></td></tr>',
			esc_html__( 'Site key', 'baltoro-secure-my-site' ),
			esc_attr( (string) Settings::get( 'captcha_site_key', '' ) )
		);
		printf(
			'<tr><th scope="row"><label for="swph-captcha-secret">%1$s</label></th><td><input type="password" id="swph-captcha-secret" name="swph_captcha_secret" class="regular-text code" value="" autocomplete="new-password" spellcheck="false" %2$s />',
			esc_html__( 'Secret key', 'baltoro-secure-my-site' ),
			$saved ? '' : 'required'
		);
		echo '<p class="description">';
		if ( $saved ) {
			echo esc_html__( 'A secret key is saved. Leave this empty to keep it. New keys turn the CAPTCHA off until you test them.', 'baltoro-secure-my-site' );
		} else {
			printf(
				'%1$s <a href="%2$s" target="_blank" rel="noopener noreferrer">%3$s</a>',
				esc_html__( 'In Cloudflare, add a Turnstile widget in Managed mode with this site\'s domain, then copy both keys here.', 'baltoro-secure-my-site' ),
				esc_url( self::DASHBOARD ),
				esc_html__( 'Get keys from Cloudflare', 'baltoro-secure-my-site' )
			);
			if ( Settings::is_network() ) {
				echo ' ' . esc_html__( 'Add the domain of every site in the network.', 'baltoro-secure-my-site' );
			}
		}
		echo '</p></td></tr></table><p class="submit">';
		printf( '<button type="submit" name="swph_captcha_do" value="keys" class="button %1$s" data-testid="swph-captcha-save-keys">%2$s</button>', $saved ? '' : 'button-primary', esc_html__( 'Save keys', 'baltoro-secure-my-site' ) );
		if ( $saved ) {
			// The key fields must not stop someone from removing the keys.
			printf( ' <button type="submit" name="swph_captcha_do" value="forget" class="button" formnovalidate data-testid="swph-captcha-forget">%s</button>', esc_html__( 'Remove keys', 'baltoro-secure-my-site' ) );
		}
		echo '</p></form>';
	}

	/**
	 * Handle both forms.
	 */
	public static function save(): void {
		Page::guard();
		check_admin_referer( self::ACTION );
		$do = isset( $_POST['swph_captcha_do'] ) ? sanitize_key( wp_unslash( $_POST['swph_captcha_do'] ) ) : '';
		if ( 'keys' === $do ) {
			$message = self::save_keys(
				isset( $_POST['swph_captcha_site_key'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['swph_captcha_site_key'] ) ) ) : '',
				isset( $_POST['swph_captcha_secret'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['swph_captcha_secret'] ) ) ) : ''
			);
		} elseif ( 'on' === $do || 'forms' === $do ) {
			$forms   = isset( $_POST['swph_captcha_forms'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['swph_captcha_forms'] ) ) : array();
			$message = self::save_forms( $forms );
			if ( null === $message ) {
				$message = 'on' === $do ? self::turn_on( Captcha::token() ) : array( 'success' => __( 'Settings saved.', 'baltoro-secure-my-site' ) );
			}
		} elseif ( 'off' === $do || 'forget' === $do ) {
			Settings::set( 'captcha_on', false );
			if ( 'forget' === $do ) {
				Settings::set( 'captcha_site_key', '' );
				Settings::set( 'captcha_secret', '' );
			}
			Captcha::forget();
			$message = array( 'success' => 'off' === $do ? __( 'The CAPTCHA is off. Your keys are still saved.', 'baltoro-secure-my-site' ) : __( 'The CAPTCHA is off and your keys were removed.', 'baltoro-secure-my-site' ) );
		} else {
			$message = array( 'error' => __( 'Nothing was changed. Please try again.', 'baltoro-secure-my-site' ) );
		}
		Page::flash( $message );
		wp_safe_redirect( Page::url( Page::SETTINGS ) . '#swph-captcha' );
		exit;
	}

	/**
	 * Save new keys, which turns the CAPTCHA off until they are tested.
	 *
	 * @param string $site_key Site key.
	 * @param string $secret   Secret key, or empty to keep the saved one.
	 * @return array<string,string> Message for the next page.
	 */
	public static function save_keys( string $site_key, string $secret ): array {
		$old_key    = (string) Settings::get( 'captcha_site_key', '' );
		$old_secret = (string) Settings::get( 'captcha_secret', '' );
		if ( ! preg_match( '/^[A-Za-z0-9_-]{10,100}$/D', $site_key ) || ( '' !== $secret && ! preg_match( '/^[A-Za-z0-9_-]{20,150}$/D', $secret ) ) ) {
			return array( 'error' => __( 'Those don\'t look like Turnstile keys. Copy both again from your widget in Cloudflare.', 'baltoro-secure-my-site' ) );
		}
		// Cloudflare's published dummy keys: some let everyone through.
		if ( preg_match( '/^[123]x0{10}/', $site_key ) || preg_match( '/^[123]x0{10}/', $secret ) ) {
			return array( 'error' => __( 'Those are Cloudflare\'s demo keys, which don\'t protect anything. Use the keys of your own widget.', 'baltoro-secure-my-site' ) );
		}
		if ( '' === $secret && ( '' === $old_secret || $site_key !== $old_key ) ) {
			return array( 'error' => __( 'Enter the secret key that belongs to this site key.', 'baltoro-secure-my-site' ) );
		}
		if ( $site_key === $old_key && ( '' === $secret || $secret === $old_secret ) ) {
			return array( 'success' => __( 'These keys were already saved.', 'baltoro-secure-my-site' ) );
		}
		Settings::set( 'captcha_on', false );
		Settings::set( 'captcha_site_key', $site_key );
		Settings::set( 'captcha_secret', $secret );
		Captcha::forget();
		return array( 'success' => __( 'Keys saved. Now test them below to turn the CAPTCHA on.', 'baltoro-secure-my-site' ) );
	}

	/**
	 * Save which forms show it.
	 *
	 * @param string[] $forms Forms.
	 * @return array<string,string>|null Error message, or null when saved.
	 */
	private static function save_forms( array $forms ): ?array {
		$forms = array_values( array_intersect( Captcha::FORMS, $forms ) );
		if ( array() === $forms ) {
			return array( 'error' => __( 'Choose at least one form, or turn the CAPTCHA off.', 'baltoro-secure-my-site' ) );
		}
		Settings::set( 'captcha_forms', $forms );
		return null;
	}

	/**
	 * Turn it on if Cloudflare confirms the answer the admin just gave.
	 *
	 * @param string $token Answer.
	 * @return array<string,string> Message for the next page.
	 */
	public static function turn_on( string $token ): array {
		if ( ! Captcha::has_keys() ) {
			return array( 'error' => __( 'Save both keys first.', 'baltoro-secure-my-site' ) );
		}
		$result = Turnstile::check( $token, (string) Settings::get( 'captcha_secret', '' ), Captcha::action( self::TEST ), Captcha::hosts() );
		if ( Turnstile::OK === $result ) {
			Settings::set( 'captcha_on', true );
			Captcha::forget();
			// The admin's own browser doesn't need it, even if Cloudflare is down.
			( new Protection() )->remember_device( get_current_user_id() );
			return array( 'success' => __( 'The keys work and the CAPTCHA is on. Locked out? Add define( \'SWPH_DISABLE_CAPTCHA\', true ); to wp-config.php.', 'baltoro-secure-my-site' ) );
		}
		$why = array(
			// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Names the service in help text; nothing is loaded.
			Turnstile::MISSING => __( 'The check on this page wasn\'t complete. Wait until it shows success, then press the button. If it never does, the site key is wrong, this site\'s domain is missing from the widget in Cloudflare, or your browser blocks challenges.cloudflare.com.', 'baltoro-secure-my-site' ),
			Turnstile::SECRET  => __( 'Cloudflare doesn\'t accept the secret key. Copy it again from your widget and save it.', 'baltoro-secure-my-site' ),
			Turnstile::HOST    => __( 'Cloudflare confirmed the check, but for a different domain than this site\'s address. Check Settings > General.', 'baltoro-secure-my-site' ),
			// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Names the service in help text; nothing is loaded.
			Turnstile::DOWN    => __( 'Your server couldn\'t reach challenges.cloudflare.com. Ask your host to allow outgoing requests to it, then try again.', 'baltoro-secure-my-site' ),
		);
		return array( 'error' => __( 'The CAPTCHA was not turned on.', 'baltoro-secure-my-site' ) . ' ' . ( $why[ $result ] ?? __( 'Cloudflare refused the check. Reload the page and try again. If it keeps failing, the two keys may be from different widgets.', 'baltoro-secure-my-site' ) ) );
	}

	/**
	 * Tell admins when checks stopped working.
	 */
	public static function problem_notice(): void {
		if ( ! Captcha::active() || ! current_user_can( Page::capability() ) || ! Page::notice_screen( array( 'dashboard' ) ) ) {
			return;
		}
		$text = array(
			Turnstile::SECRET => __( 'Cloudflare no longer accepts the CAPTCHA\'s secret key, so your forms are working without a CAPTCHA. Save new keys and test them.', 'baltoro-secure-my-site' ),
			Turnstile::DOWN   => __( 'Your server couldn\'t reach Cloudflare to check a CAPTCHA in the last day, so some visitors were let through without it. This notice goes away once a check works.', 'baltoro-secure-my-site' ),
			Turnstile::HOST   => __( 'A CAPTCHA was refused in the last day because it came from a domain that isn\'t this site\'s address. If your login page is on more than one domain, a developer can add them with the swph_captcha_hosts filter.', 'baltoro-secure-my-site' ),
			Turnstile::ODD    => __( 'Cloudflare gave an answer the plugin couldn\'t read, so a visitor\'s CAPTCHA was refused in the last day. If it keeps happening, turn the CAPTCHA off and contact support.', 'baltoro-secure-my-site' ),
		)[ (string) get_site_transient( Captcha::key( Captcha::PROBLEM ) ) ] ?? '';
		if ( '' === $text ) {
			return;
		}
		printf( '<div class="notice notice-warning" data-testid="swph-captcha-problem"><p>%1$s <a href="%2$s">%3$s</a></p></div>', esc_html( $text ), esc_url( Page::url( Page::SETTINGS ) . '#swph-captcha' ), esc_html__( 'CAPTCHA settings', 'baltoro-secure-my-site' ) );
	}
}
