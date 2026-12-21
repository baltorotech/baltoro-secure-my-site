<?php
/**
 * Baltoro Security > Get help: send a problem report to BaltoroTech, or copy it.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Module;
use SWPH\Playground;
use SWPH\Settings;
use SWPH\Support\Report;

defined( 'ABSPATH' ) || exit;

/**
 * Nothing is sent until the admin has read the report, ticked the consent box
 * and pressed Send. There is no background sending.
 */
final class HelpPage implements Module {

	/**
	 * Menu slug.
	 */
	const SLUG = 'swph-help';

	/**
	 * Form action and nonce name.
	 */
	const ACTION = 'swph_support_send';

	/**
	 * Where reports go. A constant, not a setting, so nothing can redirect them.
	 */
	const ENDPOINT = 'https://support.baltorotech.com/v1/report';

	/**
	 * Our privacy policy.
	 */
	const PRIVACY_URL = 'https://baltorotech.com/privacy/';

	/**
	 * The plugin's public support forum.
	 */
	const FORUM_URL = 'https://wordpress.org/support/plugin/baltoro-secure-my-site/';

	/**
	 * Shortest and longest message, in characters.
	 */
	const MIN_MESSAGE = 10;
	const MAX_MESSAGE = 5000;

	/**
	 * Seconds to wait between two reports from one site.
	 */
	const COOLDOWN = 60;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		if ( ! self::enabled() ) {
			return;
		}
		add_action( Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( $this, 'menu' ), 999 );
		add_action( 'admin_post_' . self::ACTION, array( $this, 'handle_send' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'script' ) );
		add_action( 'admin_init', array( $this, 'privacy_policy' ) );
	}

	/**
	 * Whether the page is on. Agencies can hide it with SWPH_DISABLE_SUPPORT.
	 */
	public static function enabled(): bool {
		return ! ( defined( 'SWPH_DISABLE_SUPPORT' ) && SWPH_DISABLE_SUPPORT );
	}

	/**
	 * Add the submenu page, last under Security.
	 */
	public function menu(): void {
		add_submenu_page( Page::SLUG, __( 'Get help', 'baltoro-secure-my-site' ), __( 'Get help', 'baltoro-secure-my-site' ), Page::capability(), self::SLUG, array( $this, 'render' ), 90 );
	}

	/**
	 * The page script, on this page only.
	 *
	 * @param string $hook Admin page hook.
	 */
	public function script( $hook ): void {
		if ( false === strpos( (string) $hook, self::SLUG ) ) {
			return;
		}
		wp_enqueue_script( 'swph-help', plugins_url( 'assets/js/help.js', SWPH_FILE ), array(), SWPH_VERSION, true );
		wp_localize_script(
			'swph-help',
			'swphHelp',
			array(
				'copied'      => __( 'Report copied, without your name or email. Paste it into a new topic on the forum.', 'baltoro-secure-my-site' ),
				'copyFailed'  => __( 'Your browser blocked copying. The report is selected in the box below: press Ctrl+C or Cmd+C.', 'baltoro-secure-my-site' ),
				'copyBox'     => __( 'Report to copy', 'baltoro-secure-my-site' ),
				'emptyNote'   => __( '(Your message will appear here.)', 'baltoro-secure-my-site' ),
				'sending'     => __( 'Sending…', 'baltoro-secure-my-site' ),
				'nameLabel'   => __( 'Name', 'baltoro-secure-my-site' ),
				'emailLabel'  => __( 'Reply to', 'baltoro-secure-my-site' ),
				'messageHead' => __( '## Message', 'baltoro-secure-my-site' ),
			)
		);
	}

	/**
	 * Suggested text for the site's privacy policy.
	 */
	public function privacy_policy(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		wp_add_privacy_policy_content(
			'Baltoro Secure My Site',
			'<p>' . esc_html__( 'When a site administrator chooses to send a support request from Baltoro Security > Get help, the message, the name and email they enter, and the site details they leave ticked (such as the site address, WordPress, PHP and plugin versions) are sent to BaltoroTech at support.baltorotech.com so we can answer. It is used only for that, kept for 90 days, and nothing is sent without that action.', 'baltoro-secure-my-site' ) . ' <a href="' . esc_url( self::PRIVACY_URL ) . '">' . esc_html__( 'BaltoroTech privacy policy', 'baltoro-secure-my-site' ) . '</a></p>'
		);
	}

	/**
	 * Key of the per-user draft kept when sending fails.
	 */
	private static function draft_key(): string {
		return 'swph_help_draft_' . get_current_user_id();
	}

	/**
	 * Render the page.
	 */
	public function render(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		$user     = wp_get_current_user();
		$draft    = get_transient( self::draft_key() );
		$draft    = is_array( $draft ) ? $draft : array();
		$message  = (string) ( $draft['message'] ?? '' );
		$name     = (string) ( $draft['name'] ?? $user->display_name );
		$email    = (string) ( $draft['email'] ?? $user->user_email );
		$keys     = isset( $draft['keys'] ) ? (array) $draft['keys'] : Report::SECTIONS;
		$sections = Report::sections();
		$demo     = Playground::is();

		echo '<div class="wrap swph swph-help">';
		echo Help::heading( 'h1', __( 'Get help', 'baltoro-secure-my-site' ), 'get-help', '', 'help' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		echo '<p class="swph-lede">' . esc_html__( 'Tell us what went wrong and send it to the BaltoroTech team, with the site details we need to help. You see everything before it is sent, and you choose what to include.', 'baltoro-secure-my-site' ) . '</p>';
		Page::render_flash();
		if ( $demo ) {
			echo '<div class="notice notice-info inline"><p>' . esc_html__( 'Sending is turned off in this demo site. You can still copy the report.', 'baltoro-secure-my-site' ) . '</p></div>';
		}

		echo '<div class="swph-help__layout">';

		// The form.
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="swph-help__form" id="swph-help-form" data-testid="swph-help-form">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION ) . '" />';
		wp_nonce_field( self::ACTION );

		echo '<div class="swph-field">';
		echo '<label for="swph-help-message" class="swph-field__label">' . esc_html__( 'What is going wrong?', 'baltoro-secure-my-site' ) . '</label>';
		echo '<p class="description" id="swph-help-message-hint">' . esc_html__( 'What you did, what you expected, and what happened instead. Error messages help most. Please don\'t include passwords.', 'baltoro-secure-my-site' ) . '</p>';
		printf(
			'<textarea id="swph-help-message" name="swph_message" rows="8" class="large-text" required minlength="%1$d" maxlength="%2$d" aria-describedby="swph-help-message-hint" data-testid="swph-help-message">%3$s</textarea>',
			(int) self::MIN_MESSAGE,
			(int) self::MAX_MESSAGE,
			esc_textarea( $message )
		);
		echo '</div>';

		echo '<div class="swph-field-row">';
		echo '<div class="swph-field"><label for="swph-help-name" class="swph-field__label">' . esc_html__( 'Your name', 'baltoro-secure-my-site' ) . '</label>';
		echo '<input type="text" id="swph-help-name" name="swph_name" class="regular-text" maxlength="100" autocomplete="name" value="' . esc_attr( $name ) . '" data-testid="swph-help-name" /></div>';
		echo '<div class="swph-field"><label for="swph-help-email" class="swph-field__label">' . esc_html__( 'Reply to this email', 'baltoro-secure-my-site' ) . '</label>';
		echo '<input type="email" id="swph-help-email" name="swph_email" class="regular-text" maxlength="200" required autocomplete="email" value="' . esc_attr( $email ) . '" aria-describedby="swph-help-email-hint" data-testid="swph-help-email" />';
		echo '<p class="description" id="swph-help-email-hint">' . esc_html__( 'We only use it to answer this request.', 'baltoro-secure-my-site' ) . '</p></div>';
		echo '</div>';

		echo '<fieldset class="swph-field swph-help__sections"><legend class="swph-field__label">' . esc_html__( 'Include with your message', 'baltoro-secure-my-site' ) . '</legend>';
		foreach ( $sections as $key => $section ) {
			printf(
				'<label class="swph-help__section"><input type="checkbox" name="swph_include[]" value="%1$s" %2$s data-section="%1$s" data-testid="swph-help-include-%1$s" /> <span><strong>%3$s</strong><span class="swph-help__hint">%4$s</span></span></label>',
				esc_attr( $key ),
				checked( in_array( $key, $keys, true ), true, false ),
				esc_html( $section['title'] ),
				esc_html( $section['hint'] )
			);
		}
		echo '<p class="description">' . esc_html__( 'Never included: passwords, keys, wp-config.php values, your login address, IP addresses, or other users.', 'baltoro-secure-my-site' ) . '</p>';
		echo '</fieldset>';

		echo '<h2 class="swph-help__choose">' . esc_html__( 'How would you like help?', 'baltoro-secure-my-site' ) . '</h2>';
		echo '<div class="swph-help__ways">';

		// Private: to BaltoroTech.
		echo '<div class="swph-help__way">';
		echo '<h3>' . esc_html__( 'Send privately', 'baltoro-secure-my-site' ) . '</h3>';
		echo '<p>' . esc_html__( 'Only the BaltoroTech team sees it, and we reply by email. Best for security problems or anything you\'d rather not post in public.', 'baltoro-secure-my-site' ) . '</p>';
		printf(
			'<p class="swph-help__consent"><label><input type="checkbox" name="swph_consent" value="1" required data-testid="swph-help-consent" %1$s /> %2$s</label></p>',
			disabled( $demo, true, false ),
			esc_html__( 'Send my message and the details shown to BaltoroTech so they can help me.', 'baltoro-secure-my-site' )
		);
		printf(
			'<p class="swph-help__actions"><button type="submit" class="button button-primary" data-testid="swph-help-send" %1$s>%2$s</button></p>',
			disabled( $demo, true, false ),
			esc_html__( 'Send privately', 'baltoro-secure-my-site' )
		);
		/* translators: %s: link to the privacy policy. */
		echo '<p class="description">' . sprintf( esc_html__( 'Used only to answer you, and kept for 90 days. %s', 'baltoro-secure-my-site' ), '<a href="' . esc_url( self::PRIVACY_URL ) . '" target="_blank" rel="noopener">' . esc_html__( 'Privacy policy', 'baltoro-secure-my-site' ) . '</a>' ) . '</p>';
		echo '</div>';

		// Public: the WordPress.org forum.
		echo '<div class="swph-help__way">';
		echo '<h3>' . esc_html__( 'Ask on the WordPress.org forum', 'baltoro-secure-my-site' ) . '</h3>';
		echo '<p>' . esc_html__( 'The button copies the report, without your name and email, and opens the forum so you can paste it into a new topic. Forum posts are public: untick anything you\'d rather not share.', 'baltoro-secure-my-site' ) . '</p>';
		echo '<p class="swph-help__actions">';
		printf(
			'<a class="button" href="%1$s" target="_blank" rel="noopener" id="swph-help-forum" data-testid="swph-help-forum">%2$s<span class="screen-reader-text"> %3$s</span></a>',
			esc_url( self::FORUM_URL . '#new-topic-0' ),
			esc_html__( 'Copy report and open the forum', 'baltoro-secure-my-site' ),
			/* translators: accessibility text for a link that opens in a new tab. */
			esc_html__( '(opens in a new tab)', 'baltoro-secure-my-site' )
		);
		echo '<button type="button" class="button-link" id="swph-help-copy" hidden data-testid="swph-help-copy">' . esc_html__( 'Copy report only', 'baltoro-secure-my-site' ) . '</button>';
		echo '</p>';
		echo '</div>';

		echo '</div>';
		echo '<p class="swph-help__status" role="status" aria-live="polite" id="swph-help-status"></p>';
		echo '</form>';

		// The preview.
		echo '<section class="swph-help__preview" aria-labelledby="swph-help-preview-title">';
		echo '<h2 id="swph-help-preview-title">' . esc_html__( 'What will be sent', 'baltoro-secure-my-site' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Exactly this, and nothing else. Untick a section to leave it out.', 'baltoro-secure-my-site' ) . '</p>';
		echo '<div class="swph-report" id="swph-help-report" tabindex="0" role="region" aria-label="' . esc_attr__( 'Report preview', 'baltoro-secure-my-site' ) . '" data-testid="swph-help-report">';
		echo '<pre class="swph-report__block" data-part="message"></pre>';
		foreach ( $sections as $key => $section ) {
			printf(
				'<pre class="swph-report__block" data-part="%1$s"%2$s>%3$s</pre>',
				esc_attr( $key ),
				in_array( $key, $keys, true ) ? '' : ' hidden',
				esc_html( Report::section_text( $section ) )
			);
		}
		echo '</div></section>';

		echo '</div></div>';
	}

	/**
	 * Send the report.
	 */
	public function handle_send(): void {
		Page::guard();
		check_admin_referer( self::ACTION );

		$message = isset( $_POST['swph_message'] ) ? sanitize_textarea_field( wp_unslash( $_POST['swph_message'] ) ) : '';
		$name    = isset( $_POST['swph_name'] ) ? Report::clean( sanitize_text_field( wp_unslash( $_POST['swph_name'] ) ), 100 ) : '';
		$email   = isset( $_POST['swph_email'] ) ? sanitize_email( wp_unslash( $_POST['swph_email'] ) ) : '';
		$keys    = isset( $_POST['swph_include'] ) ? array_values( array_intersect( Report::SECTIONS, array_map( 'sanitize_key', (array) wp_unslash( $_POST['swph_include'] ) ) ) ) : array();
		$message = function_exists( 'mb_substr' ) ? mb_substr( $message, 0, self::MAX_MESSAGE ) : substr( $message, 0, self::MAX_MESSAGE );

		$draft = array(
			'message' => $message,
			'name'    => $name,
			'email'   => $email,
			'keys'    => $keys,
		);

		$error = '';
		if ( Playground::is() ) {
			$error = __( 'Sending is turned off in this demo site.', 'baltoro-secure-my-site' );
		} elseif ( empty( $_POST['swph_consent'] ) ) {
			$error = __( 'Nothing was sent. Tick the box to agree to send the report, then press Send again.', 'baltoro-secure-my-site' );
		} elseif ( ( function_exists( 'mb_strlen' ) ? mb_strlen( trim( $message ) ) : strlen( trim( $message ) ) ) < self::MIN_MESSAGE ) {
			$error = __( 'Nothing was sent. Please describe the problem in a sentence or two.', 'baltoro-secure-my-site' );
		} elseif ( ! is_email( $email ) ) {
			$error = __( 'Nothing was sent. Please enter an email address we can reply to.', 'baltoro-secure-my-site' );
		} elseif ( get_site_transient( 'swph_help_sent' ) ) {
			$error = __( 'A report was sent from this site a moment ago. Please wait a minute before sending another.', 'baltoro-secure-my-site' );
		}

		if ( '' === $error ) {
			$result = self::send( Report::payload( $message, $name, $email, Report::sections(), $keys ) );
			if ( isset( $result['ref'] ) ) {
				set_site_transient( 'swph_help_sent', 1, self::COOLDOWN );
				delete_transient( self::draft_key() );
				Page::flash(
					array(
						/* translators: %s: request reference, such as BSM-7KQ2X9. */
						'success' => sprintf( __( 'Sent. Your reference is %s. We will reply to the email you gave.', 'baltoro-secure-my-site' ), $result['ref'] ),
					)
				);
				wp_safe_redirect( Page::url( self::SLUG ) );
				exit;
			}
			$error = $result['error'];
		}

		set_transient( self::draft_key(), $draft, 30 * MINUTE_IN_SECONDS );
		Page::flash( array( 'error' => $error ) );
		wp_safe_redirect( Page::url( self::SLUG ) );
		exit;
	}

	/**
	 * Post the report and read the answer.
	 *
	 * @param array $payload Body from Report::payload().
	 * @return array{ref?:string,error?:string}
	 */
	public static function send( array $payload ): array {
		$fallback = __( 'We couldn\'t send your report just now, and your message is kept below. Please try again later, or ask on the WordPress.org forum with the button below.', 'baltoro-secure-my-site' );

		$response = wp_remote_post(
			self::ENDPOINT,
			array(
				'timeout'     => 15,
				'redirection' => 0,
				'sslverify'   => true,
				// Our own user agent: WordPress's default one carries the site address.
				'user-agent'  => 'BaltoroSecureMySite/' . SWPH_VERSION,
				'headers'     => array( 'Content-Type' => 'application/json' ),
				'body'        => (string) wp_json_encode( $payload ),
				'cookies'     => array(),
			)
		);
		if ( is_wp_error( $response ) ) {
			return array( 'error' => $fallback );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( 200 === $code && is_array( $body ) && ! empty( $body['ok'] ) && isset( $body['ref'] ) && is_string( $body['ref'] ) && preg_match( '/^[A-Z0-9-]{4,20}$/', $body['ref'] ) ) {
			return array( 'ref' => $body['ref'] );
		}
		if ( 429 === $code ) {
			return array( 'error' => __( 'Too many reports were sent from this site today. Please try again tomorrow, or post on the WordPress.org support forum.', 'baltoro-secure-my-site' ) );
		}
		return array( 'error' => $fallback );
	}
}
