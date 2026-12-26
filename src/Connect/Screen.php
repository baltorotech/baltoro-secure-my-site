<?php
/**
 * The Connect opt-in, the email check and the Connection settings.
 *
 * @package SWPH
 */

namespace SWPH\Connect;

use SWPH\Admin\Page;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Markup for Connect. Every button is a POST form with a nonce; none of
 * these screens sends anything until a button is pressed.
 */
final class Screen {

	const PRIVACY = 'https://baltorotech.com/privacy/';
	const TERMS   = 'https://baltorotech.com/terms/';

	/**
	 * The opt-in box.
	 *
	 * @param string $context 'setup', 'page', 'update' or 'reconnect'.
	 * @param string $back    Where to go afterwards: 'setup', a page slug or ''.
	 */
	public static function optin( string $context, string $back = '' ): void {
		$user  = wp_get_current_user();
		$first = trim( (string) $user->first_name );
		$name  = trim( $first . ' ' . trim( (string) $user->last_name ) );
		$name  = '' === $name ? (string) $user->display_name : $name;
		$first = '' === $first ? (string) $user->display_name : $first;

		echo '<div class="swph-connect" id="swph-connect" data-testid="swph-connect-optin" data-context="' . esc_attr( $context ) . '">';
		echo '<div class="swph-connect__box"><div class="swph-connect__content">';
		if ( 'update' === $context ) {
			echo '<p class="swph-connect__intro">' . esc_html__( 'We\'ve added this opt-in so you never miss a security threat.', 'baltoro-secure-my-site' ) . '</p>';
		} elseif ( 'reconnect' === $context ) {
			echo '<p class="swph-connect__intro">' . esc_html__( 'BaltoroTech no longer recognises this site\'s key, so alerts and rule updates have stopped. Connect again to restart them.', 'baltoro-secure-my-site' ) . '</p>';
		}
		echo '<h2>' . esc_html__( 'Never miss a security threat', 'baltoro-secure-my-site' ) . '</h2>';
		/* translators: %s: the user's first name. */
		echo '<p>' . esc_html( sprintf( __( 'Hey %s,', 'baltoro-secure-my-site' ), $first ) ) . '</p>';
		echo '<p>' . esc_html__( 'Opt in to get email alerts about threats to this site and to share some basic WordPress environment info. Every alert is personal: built for this site\'s own plugins, themes and setup, never a generic blast. It also helps us make Baltoro Secure My Site work better on sites like yours. If you skip this, that\'s okay! Baltoro Secure My Site will still work just fine.', 'baltoro-secure-my-site' ) . '</p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="swph-connect-allow" class="swph-connect__fields">';
		echo '<input type="hidden" name="action" value="' . esc_attr( Connect::ALLOW ) . '" /><input type="hidden" name="return" value="' . esc_attr( $back ) . '" />';
		wp_nonce_field( Connect::ALLOW );
		printf( '<p><label for="swph-connect-name">%1$s</label><input type="text" id="swph-connect-name" name="swph_name" class="regular-text" value="%2$s" autocomplete="name" data-testid="swph-connect-name" /></p>', esc_html__( 'Your name', 'baltoro-secure-my-site' ), esc_attr( $name ) );
		printf( '<p><label for="swph-connect-email">%1$s</label><input type="email" id="swph-connect-email" name="swph_email" class="regular-text" value="%2$s" autocomplete="email" required data-testid="swph-connect-email" /></p>', esc_html__( 'Email for alerts', 'baltoro-secure-my-site' ), esc_attr( (string) $user->user_email ) );
		printf( '<p><label for="swph-connect-site">%1$s</label><input type="text" id="swph-connect-site" class="regular-text" value="%2$s" readonly /></p>', esc_html__( 'Site address', 'baltoro-secure-my-site' ), esc_attr( home_url( '/' ) ) );
		echo '<p class="swph-connect__switch"><span class="dashicons dashicons-admin-plugins" aria-hidden="true"></span><label><input type="checkbox" name="swph_extensions" value="1" checked data-testid="swph-connect-extensions" /> <span><strong>' . esc_html__( 'View plugins and themes list', 'baltoro-secure-my-site' ) . '</strong> <span class="description">' . esc_html__( 'Names, slugs and versions, so alerts can name the plugin or theme at risk.', 'baltoro-secure-my-site' ) . '</span></span></label></p>';
		echo '<p class="swph-connect__switch"><span class="dashicons dashicons-email-alt" aria-hidden="true"></span><label><input type="checkbox" name="swph_newsletter" value="1" data-testid="swph-connect-newsletter" /> <span><strong>' . esc_html__( 'Also send me the newsletter', 'baltoro-secure-my-site' ) . '</strong> <span class="description">' . esc_html__( 'Security news, tips and occasional offers, matched to this site. Sent only after you confirm your email address. Unsubscribe at any time.', 'baltoro-secure-my-site' ) . '</span></span></label></p>';
		echo '</form></div>';

		echo '<div class="swph-connect__actions">';
		printf( '<button type="submit" form="swph-connect-allow" class="button button-primary" data-testid="swph-connect-allow">%s</button>', esc_html__( 'Allow & Continue', 'baltoro-secure-my-site' ) );
		if ( 'reconnect' !== $context ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="' . esc_attr( Connect::SKIP ) . '" /><input type="hidden" name="return" value="' . esc_attr( $back ) . '" />';
			wp_nonce_field( Connect::SKIP );
			printf( '<button type="submit" class="button button-secondary" data-testid="swph-connect-skip">%s</button>', esc_html__( 'Skip', 'baltoro-secure-my-site' ) );
			echo '</form>';
		}
		echo '</div>';

		echo '<details class="swph-connect__permissions"><summary>' . esc_html__( 'This will allow Baltoro Secure My Site to:', 'baltoro-secure-my-site' ) . '</summary><ul>';
		foreach ( self::permissions() as $item ) {
			printf(
				'<li><span class="dashicons %1$s" aria-hidden="true"></span><div><strong>%2$s</strong><p>%3$s</p></div></li>',
				esc_attr( $item[0] ),
				esc_html( $item[1] ),
				esc_html( $item[2] )
			);
		}
		echo '</ul></details></div>';

		printf(
			'<p class="swph-connect__terms"><a href="%1$s" target="_blank" rel="noopener">%2$s</a> &middot; <a href="%3$s" target="_blank" rel="noopener">%4$s</a></p>',
			esc_url( self::PRIVACY ),
			esc_html__( 'Privacy Policy', 'baltoro-secure-my-site' ),
			esc_url( self::TERMS ),
			esc_html__( 'Terms of Service', 'baltoro-secure-my-site' )
		);
		echo '</div>';
	}

	/**
	 * The list under "This will allow Baltoro Secure My Site to:".
	 *
	 * @return array<int,array{0:string,1:string,2:string}> Dashicon, title, description.
	 */
	public static function permissions(): array {
		return array(
			array( 'dashicons-admin-users', __( 'View basic profile info', 'baltoro-secure-my-site' ), __( 'Your WordPress user\'s first and last name, and email address.', 'baltoro-secure-my-site' ) ),
			array( 'dashicons-admin-site-alt3', __( 'View basic website info', 'baltoro-secure-my-site' ), __( 'Homepage URL and title, WordPress and PHP versions, and site language.', 'baltoro-secure-my-site' ) ),
			array( 'dashicons-shield', __( 'View basic plugin info', 'baltoro-secure-my-site' ), __( 'Current plugin version, security score, protections on, and whether it is active or uninstalled.', 'baltoro-secure-my-site' ) ),
			array( 'dashicons-admin-plugins', __( 'View plugins and themes list', 'baltoro-secure-my-site' ), __( 'Names, slugs and versions. You can switch this off above.', 'baltoro-secure-my-site' ) ),
			array( 'dashicons-email-alt', __( 'Newsletter', 'baltoro-secure-my-site' ), __( 'Only if you tick it above: security news, tips and occasional offers, after your email address is confirmed. No spam.', 'baltoro-secure-my-site' ) ),
		);
	}

	/**
	 * The opt-in shown once on the plugin's own pages after an update.
	 */
	public static function update_prompt(): void {
		if ( ! Connect::is_update() || ! Page::notice_screen() || ( Settings::is_network() && ! is_network_admin() ) || ! Connect::should_offer() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$slug = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$view = isset( $_GET['view'] ) ? sanitize_key( wp_unslash( $_GET['view'] ) ) : '';
		if ( Page::CONNECT === $slug || 'setup' === $view ) {
			return;
		}
		self::optin( 'update', $slug );
	}

	/**
	 * The Connect page.
	 */
	public static function render_page(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$back    = isset( $_GET['return'] ) ? sanitize_key( wp_unslash( $_GET['return'] ) ) : '';
		$account = Account::get();
		echo '<div class="wrap swph swph-connect-page"><h1>' . esc_html__( 'Connect your site', 'baltoro-secure-my-site' ) . '</h1>';
		Page::render_flash();
		if ( ! Connect::can_manage() ) {
			echo '<p>' . esc_html__( 'Only a network administrator can connect this network.', 'baltoro-secure-my-site' ) . '</p></div>';
			return;
		}
		if ( '' === (string) $account['site_id'] || 'reconnect' === $account['state'] ) {
			self::optin( 'reconnect' === $account['state'] ? 'reconnect' : 'page', $back );
		} elseif ( ! $account['verified'] ) {
			self::code_form( $account, $back );
		} else {
			echo '<div class="swph-summary" data-testid="swph-connect-done"><div class="swph-summary__body">';
			echo '<p class="swph-summary__headline">' . esc_html__( 'Your site is connected', 'baltoro-secure-my-site' ) . '</p>';
			/* translators: %s: email address. */
			echo '<p class="swph-summary__text">' . esc_html( sprintf( __( 'Security alerts go to %s.', 'baltoro-secure-my-site' ), $account['email'] ) ) . '</p>';
			printf( '<p class="swph-summary__actions"><a href="%1$s">%2$s</a></p>', esc_url( Page::url( Page::SETTINGS ) . '#swph-connection' ), esc_html__( 'Connection settings', 'baltoro-secure-my-site' ) );
			echo '</div></div>';
		}
		if ( '' !== $back ) {
			printf(
				'<p><a class="button" href="%1$s" data-testid="swph-connect-continue">%2$s</a></p>',
				esc_url( Connect::return_url() ),
				'setup' === $back ? esc_html__( 'Continue to the setup', 'baltoro-secure-my-site' ) : esc_html__( 'Continue', 'baltoro-secure-my-site' )
			);
		}
		echo '</div>';
	}

	/**
	 * The email check.
	 *
	 * @param array<string,mixed> $account Account.
	 * @param string              $back    Where to go afterwards.
	 */
	private static function code_form( array $account, string $back ): void {
		$pending = is_array( $account['code'] ) ? $account['code'] : array();
		echo '<div class="swph-summary swph-connect-code" data-testid="swph-connect-code"><div class="swph-summary__body">';
		echo '<p class="swph-summary__headline">' . esc_html__( 'Check your email', 'baltoro-secure-my-site' ) . '</p>';
		if ( array() !== $pending ) {
			/* translators: %s: email address. */
			echo '<p class="swph-summary__text">' . esc_html( sprintf( __( 'We sent a 6-digit code to %s. Enter it here to confirm that security alerts can reach you. The code works for 15 minutes.', 'baltoro-secure-my-site' ), $account['email'] ) ) . '</p>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="swph-connect-code__form">';
			echo '<input type="hidden" name="action" value="' . esc_attr( Connect::CODE ) . '" /><input type="hidden" name="return" value="' . esc_attr( $back ) . '" />';
			wp_nonce_field( Connect::CODE );
			echo '<label for="swph-connect-code" class="screen-reader-text">' . esc_html__( 'Code', 'baltoro-secure-my-site' ) . '</label>';
			echo '<input type="text" id="swph-connect-code" name="swph_code" class="regular-text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" required data-testid="swph-connect-code-input" />';
			submit_button( __( 'Confirm', 'baltoro-secure-my-site' ), 'primary', 'submit', false, array( 'data-testid' => 'swph-connect-code-submit' ) );
			echo '</form>';
		} else {
			/* translators: %s: email address. */
			echo '<p class="swph-summary__text">' . esc_html( sprintf( __( 'Confirm %s with a 6-digit code, so security alerts can reach you.', 'baltoro-secure-my-site' ), $account['email'] ) ) . '</p>';
		}

		echo '<p class="swph-summary__actions">';
		self::button( Connect::RESEND, $back, array() === $pending ? __( 'Send a code', 'baltoro-secure-my-site' ) : __( 'Send a new code', 'baltoro-secure-my-site' ), 'swph-connect-resend' );
		if ( EmailCheck::fallback_ready( time() ) ) {
			self::button( Connect::SES, $back, __( 'Didn\'t get it? Send it through BaltoroTech', 'baltoro-secure-my-site' ), 'swph-connect-ses' );
		}
		echo '</p></div></div>';
	}

	/**
	 * A one-button form.
	 *
	 * @param string $action  Form action and nonce.
	 * @param string $back    Where to go afterwards.
	 * @param string $label   Button text.
	 * @param string $testid  Test ID.
	 * @param string $classes Button classes.
	 */
	private static function button( string $action, string $back, string $label, string $testid, string $classes = 'button' ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="swph-inline-form">';
		echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '" /><input type="hidden" name="return" value="' . esc_attr( $back ) . '" />';
		wp_nonce_field( $action );
		printf( '<button type="submit" class="%1$s" data-testid="%2$s">%3$s</button>', esc_attr( $classes ), esc_attr( $testid ), esc_html( $label ) );
		echo '</form>';
	}

	/**
	 * Baltoro Security > Settings > Connection.
	 */
	public static function settings_section(): void {
		if ( Account::disabled() ) {
			return;
		}
		$account = Account::get();
		echo '<h2 id="swph-connection">' . esc_html__( 'Connection', 'baltoro-secure-my-site' ) . '</h2>';
		echo '<div data-testid="swph-connection" data-state="' . esc_attr( '' === (string) $account['site_id'] ? 'off' : ( 'reconnect' === $account['state'] ? 'reconnect' : 'on' ) ) . '">';
		if ( '' === (string) $account['site_id'] ) {
			echo '<p>' . esc_html__( 'Not connected. Connect your site to get email alerts about threats to it, and firewall rule and malware signature updates.', 'baltoro-secure-my-site' ) . '</p>';
			if ( Connect::can_manage() ) {
				printf( '<p><a class="button" href="%1$s" data-testid="swph-connection-connect">%2$s</a></p>', esc_url( Connect::page_url( Page::SETTINGS ) ), esc_html__( 'Connect your site', 'baltoro-secure-my-site' ) );
			}
			echo '</div>';
			return;
		}

		if ( 'ses' === $account['channel'] && $account['verified'] ) {
			$check = __( 'Verified through BaltoroTech', 'baltoro-secure-my-site' );
		} elseif ( $account['verified'] ) {
			$check = __( 'Verified through this site\'s mail', 'baltoro-secure-my-site' );
		} else {
			$check = __( 'Not verified', 'baltoro-secure-my-site' );
		}
		echo '<table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Status', 'baltoro-secure-my-site' ) . '</th><td>';
		// The address belongs to whoever manages Connect (the network admin on networks).
		$who = Connect::can_manage()
			/* translators: %s: email address. */
			? sprintf( __( 'Connected as %s.', 'baltoro-secure-my-site' ), $account['email'] )
			: __( 'Connected.', 'baltoro-secure-my-site' );
		echo '<p>' . esc_html( $who ) . ' <span class="swph-pill swph-pill--' . ( $account['verified'] ? 'pass' : 'warn' ) . '">' . esc_html( $check ) . '</span></p>';
		if ( ! $account['verified'] && 'reconnect' !== $account['state'] ) {
			printf( '<p><a href="%1$s">%2$s</a></p>', esc_url( Connect::page_url( Page::SETTINGS ) ), esc_html__( 'Enter or send the code', 'baltoro-secure-my-site' ) );
		}
		if ( 'reconnect' === $account['state'] ) {
			echo '<p class="swph-fw-error">' . esc_html__( 'BaltoroTech no longer recognises this site\'s key, so alerts and rule updates have stopped.', 'baltoro-secure-my-site' ) . '</p>';
			printf( '<p><a class="button button-primary" href="%1$s" data-testid="swph-connection-reconnect">%2$s</a></p>', esc_url( Connect::page_url( Page::SETTINGS ) ), esc_html__( 'Reconnect', 'baltoro-secure-my-site' ) );
		}
		echo '</td></tr></table>';

		if ( ! Connect::can_manage() ) {
			echo '</div>';
			return;
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( Connect::SAVE ) . '" />';
		wp_nonce_field( Connect::SAVE );
		echo '<table class="form-table" role="presentation">';
		printf( '<tr><th scope="row"><label for="swph-connection-name">%1$s</label></th><td><input type="text" id="swph-connection-name" name="swph_name" class="regular-text" value="%2$s" /></td></tr>', esc_html__( 'Name', 'baltoro-secure-my-site' ), esc_attr( (string) $account['name'] ) );
		printf( '<tr><th scope="row"><label for="swph-connection-email">%1$s</label></th><td><input type="email" id="swph-connection-email" name="swph_email" class="regular-text" value="%2$s" required /><p class="description">%3$s</p></td></tr>', esc_html__( 'Email for alerts', 'baltoro-secure-my-site' ), esc_attr( (string) $account['email'] ), esc_html__( 'A new address gets a new code to confirm it.', 'baltoro-secure-my-site' ) );
		printf(
			'<tr><th scope="row">%1$s</th><td><label><input type="checkbox" name="swph_extensions" value="1" %2$s data-testid="swph-connection-extensions" /> %3$s</label><p class="description">%4$s</p></td></tr>',
			esc_html__( 'Plugins and themes list', 'baltoro-secure-my-site' ),
			checked( (bool) $account['extensions'], true, false ),
			esc_html__( 'Share the names, slugs and versions of installed plugins and themes', 'baltoro-secure-my-site' ),
			esc_html__( 'Lets alerts name the plugin or theme at risk. Sent with the weekly update.', 'baltoro-secure-my-site' )
		);
		echo '</table>';
		submit_button( __( 'Save', 'baltoro-secure-my-site' ), 'primary', 'submit', true, array( 'data-testid' => 'swph-connection-save' ) );
		echo '</form>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="swph-danger">';
		echo '<input type="hidden" name="action" value="' . esc_attr( Connect::DISCONNECT ) . '" />';
		wp_nonce_field( Connect::DISCONNECT );
		echo '<p>' . esc_html__( 'Disconnecting stops alerts and rule updates, and asks BaltoroTech to delete this site\'s details. The plugin keeps protecting your site.', 'baltoro-secure-my-site' ) . '</p>';
		submit_button( __( 'Disconnect', 'baltoro-secure-my-site' ), 'secondary', 'submit', false, array( 'data-testid' => 'swph-connection-disconnect' ) );
		echo '</form></div>';
	}

	/**
	 * The one-time card on the Security dashboard, a week after Skip.
	 */
	public static function card(): void {
		if ( ! Connect::card_due( time() ) ) {
			return;
		}
		echo '<div class="swph-connect-card" data-testid="swph-connect-card"><div class="swph-connect-card__body">';
		echo '<p class="swph-connect-card__title">' . esc_html__( 'Never miss a security threat', 'baltoro-secure-my-site' ) . '</p>';
		echo '<p>' . esc_html__( 'Connect your site to get email alerts built for its own plugins, themes and setup, plus firewall rule and malware signature updates. It\'s free.', 'baltoro-secure-my-site' ) . '</p>';
		echo '</div><div class="swph-connect-card__actions">';
		printf( '<a class="button button-primary" href="%1$s">%2$s</a>', esc_url( Connect::page_url( Page::SLUG ) ), esc_html__( 'Connect your site', 'baltoro-secure-my-site' ) );
		self::button( Connect::CARD, '', __( 'Dismiss', 'baltoro-secure-my-site' ), 'swph-connect-card-dismiss', 'button-link' );
		echo '</div></div>';
	}

	/**
	 * Suggested text for the site's privacy policy. Lists every field and host.
	 */
	public static function privacy_text(): string {
		return implode(
			"\n\n",
			array(
				__( 'Baltoro Secure My Site sends nothing to BaltoroTech unless a site administrator presses Allow & Continue on its Connect screen.', 'baltoro-secure-my-site' ),
				__( 'When connected, the site sends to connect.baltorotech.com: the administrator\'s name and email address as entered on that screen; the site address and title; the WordPress and PHP versions; the plugin version and whether the Pro add-on is active; the site language; whether it is a multisite network; the web server type (Apache, nginx, LiteSpeed or other); the security score and which protections are on; and, unless switched off, the names, slugs and versions of installed plugins and themes. The same details, without the name and email unless they changed, are sent once a week, and a short note is sent when the plugin is deactivated, reactivated or deleted. No visitor or user data, IP addresses or other usernames are sent.', 'baltoro-secure-my-site' ),
				__( 'When Rule updates are on, a connected site downloads firewall rules and malware signatures from rules.baltorotech.com, signed with its site key. When alerts for known flaws are on, it downloads a list of known plugin and theme flaws from the same server and compares it on the site. Security alerts and the email-confirmation code sent through BaltoroTech are delivered by Amazon SES, our email provider, to the address entered. If browser push alerts are turned on, the browser\'s push service (such as Google, Mozilla or Apple) delivers them.', 'baltoro-secure-my-site' ),
				// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Suggested privacy policy text; nothing is loaded.
				__( 'When the CAPTCHA is on, the forms it protects (log in, register, lost password or comments) load Cloudflare Turnstile from challenges.cloudflare.com. Cloudflare sees the visitor\'s IP address, browser details and the page\'s address. The site then sends Cloudflare its secret key and the one-time answer, never the username, password, email or comment. Turnstile privacy policy: https://www.cloudflare.com/turnstile-privacy-policy/', 'baltoro-secure-my-site' ),
				__( 'When the leaked password check is on, the first 5 characters of a password\'s SHA-1 hash are sent to Have I Been Pwned (api.pwnedpasswords.com) when someone chooses a password, and when a person who can edit the site logs in. The password, the full hash, the username and the site address are not sent.', 'baltoro-secure-my-site' ),
				__( 'The email address is used for security alerts about the connected site. It gets the BaltoroTech newsletter (security news, tips and occasional offers, matched to the site) only if the administrator ticks "Also send me the newsletter" and the address is confirmed (with the 6-digit code or a confirmation link); every newsletter has an unsubscribe link.', 'baltoro-secure-my-site' ),
				__( 'Disconnect on Security > Settings asks BaltoroTech to delete the site\'s details, keeping only a record of the consent. Privacy policy: https://baltorotech.com/privacy/ Terms: https://baltorotech.com/terms/', 'baltoro-secure-my-site' ),
			)
		);
	}
}
