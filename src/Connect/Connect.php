<?php
/**
 * Connect your site: the opt-in for alerts, its forms and the weekly heartbeat.
 *
 * @package SWPH
 */

namespace SWPH\Connect;

use SWPH\Activator;
use SWPH\Admin\Dashboard;
use SWPH\Admin\Page;
use SWPH\Module;

defined( 'ABSPATH' ) || exit;

/**
 * Nothing is sent before the admin presses Allow & Continue. Skip is final:
 * the opt-in is not shown again, apart from one small card on the dashboard
 * a week later, which can be dismissed for good. The plugin works the same
 * either way. SWPH_DISABLE_CONNECT in wp-config.php removes all of it.
 */
final class Connect implements Module {

	/**
	 * Network option: when and how the admin answered the opt-in, and whether the reminder card was dismissed.
	 */
	const ASKED = 'swph_connect_asked';

	/**
	 * Network option: 'update' when the plugin was already in use before Connect
	 * arrived (so the opt-in is shown once on its pages), 'new' otherwise.
	 */
	const ORIGIN = 'swph_connect_origin';

	/**
	 * Weekly heartbeat.
	 */
	const BEAT = 'swph_connect_beat';

	/**
	 * The version of the opt-in wording people agree to.
	 */
	const CONSENT = '2026-12-18';

	/**
	 * Days after Skip before the dashboard card shows.
	 */
	const CARD_DAYS = 7;

	/**
	 * Form actions.
	 */
	const ALLOW      = 'swph_connect_allow';
	const SKIP       = 'swph_connect_skip';
	const CODE       = 'swph_connect_code';
	const RESEND     = 'swph_connect_resend';
	const SES        = 'swph_connect_ses';
	const SAVE       = 'swph_connect_save';
	const DISCONNECT = 'swph_connect_disconnect';
	const CARD       = 'swph_connect_card';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( self::BEAT, array( __CLASS__, 'beat' ) );
		if ( Account::disabled() ) {
			return;
		}
		add_action( 'admin_init', array( __CLASS__, 'admin_init' ) );
		add_action( \SWPH\Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( __CLASS__, 'menu' ), 20 );
		add_action( 'admin_head', array( __CLASS__, 'hide_menu' ) );
		add_action( 'admin_notices', array( Screen::class, 'update_prompt' ) );
		add_action( 'network_admin_notices', array( Screen::class, 'update_prompt' ) );
		foreach ( array(
			self::ALLOW      => 'handle_allow',
			self::SKIP       => 'handle_skip',
			self::CODE       => 'handle_code',
			self::RESEND     => 'handle_resend',
			self::SES        => 'handle_ses',
			self::SAVE       => 'handle_save',
			self::DISCONNECT => 'handle_disconnect',
			self::CARD       => 'handle_card',
		) as $action => $method ) {
			add_action( 'admin_post_' . $action, array( __CLASS__, $method ) );
		}
	}

	/**
	 * Remember whether this is an update, keep the heartbeat in step, and add
	 * the privacy policy text.
	 */
	public static function admin_init(): void {
		if ( false === get_site_option( self::ORIGIN ) ) {
			$previous = (string) get_option( Activator::VERSION_OPTION, '' );
			$update   = ( '' !== $previous && version_compare( $previous, SWPH_VERSION, '<' ) ) || false !== get_option( Dashboard::SETUP_DONE );
			update_site_option( self::ORIGIN, $update ? 'update' : 'new' );
		}
		self::sync_schedule();
		if ( function_exists( 'wp_add_privacy_policy_content' ) ) {
			wp_add_privacy_policy_content( __( 'Baltoro Secure My Site', 'baltoro-secure-my-site' ), wp_kses_post( wpautop( Screen::privacy_text(), false ) ) );
		}
	}

	/**
	 * The Connect page. It is reached from the opt-in and Settings, so it is
	 * registered under Security and then taken out of the menu.
	 */
	public static function menu(): void {
		add_submenu_page( Page::SLUG, __( 'Connect your site', 'baltoro-secure-my-site' ), __( 'Connect', 'baltoro-secure-my-site' ), Page::capability(), Page::CONNECT, array( Screen::class, 'render_page' ) );
	}

	/**
	 * Take the Connect page out of the menu once WordPress has checked access to it.
	 */
	public static function hide_menu(): void {
		remove_submenu_page( Page::SLUG, Page::CONNECT );
	}

	/**
	 * Whether the current user may connect or disconnect. The account is
	 * shared by the whole network, so on multisite only a network admin may.
	 */
	public static function can_manage(): bool {
		return current_user_can( is_multisite() ? 'manage_network_options' : 'manage_options' );
	}

	/**
	 * How the admin answered the opt-in: at (time), how ('allow' or 'skip'), card ('dismissed').
	 *
	 * @return array<string,mixed>
	 */
	public static function asked(): array {
		$asked = get_site_option( self::ASKED, array() );
		return is_array( $asked ) ? $asked : array();
	}

	/**
	 * Record an answer.
	 *
	 * @param array<string,mixed> $changes Changes.
	 */
	private static function mark( array $changes ): void {
		update_site_option( self::ASKED, array_merge( self::asked(), $changes ) );
	}

	/**
	 * Whether to offer the opt-in at all: never answered, never connected.
	 */
	public static function should_offer(): bool {
		return ! Account::disabled() && self::can_manage() && array() === self::asked() && '' === (string) Account::get()['site_id'];
	}

	/**
	 * Whether this site was using the plugin before Connect arrived.
	 */
	public static function is_update(): bool {
		return 'update' === get_site_option( self::ORIGIN );
	}

	/**
	 * Whether the dashboard card shows: a week or more after Skip, until dismissed.
	 *
	 * @param int $now Unix time.
	 */
	public static function card_due( int $now ): bool {
		$asked = self::asked();
		return ! Account::disabled() && self::can_manage() && 'skip' === ( $asked['how'] ?? '' ) && empty( $asked['card'] )
			&& $now - (int) ( $asked['at'] ?? $now ) >= self::CARD_DAYS * DAY_IN_SECONDS && '' === (string) Account::get()['site_id'];
	}

	/**
	 * Where to go after a form: the setup screen, one of our pages, or the Connect page.
	 *
	 * @param string $fallback Page slug to use when none was asked for.
	 */
	public static function return_url( string $fallback = Page::CONNECT ): string {
		// phpcs:ignore WordPress.Security.NonceVerification -- Each handler checks its nonce first; this only picks a page of ours.
		$return = isset( $_REQUEST['return'] ) ? sanitize_key( wp_unslash( $_REQUEST['return'] ) ) : '';
		if ( 'setup' === $return ) {
			return Dashboard::setup_url();
		}
		return Page::url( 0 === strpos( $return, 'swph' ) ? $return : $fallback );
	}

	/**
	 * The Connect page, keeping where to go back to.
	 *
	 * @param string $back 'setup', a page slug or ''.
	 */
	public static function page_url( string $back = '' ): string {
		$url = Page::url( Page::CONNECT );
		return '' === $back ? $url : add_query_arg( 'return', rawurlencode( $back ), $url );
	}

	/**
	 * Stop a handler unless the user may manage Connect. Each handler checks
	 * its nonce right after.
	 */
	private static function guard(): void {
		Page::guard();
		if ( Account::disabled() || ! self::can_manage() ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
	}

	/**
	 * Redirect and stop.
	 *
	 * @param string $url Address.
	 */
	private static function go( string $url ): void {
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Allow & Continue: the first and only time the site details leave without a key.
	 */
	public static function handle_allow(): void {
		self::guard();
		check_admin_referer( self::ALLOW );
		$name       = isset( $_POST['swph_name'] ) ? sanitize_text_field( wp_unslash( $_POST['swph_name'] ) ) : '';
		$email      = isset( $_POST['swph_email'] ) ? sanitize_email( wp_unslash( $_POST['swph_email'] ) ) : '';
		$extensions = ! empty( $_POST['swph_extensions'] );
		$newsletter = ! empty( $_POST['swph_newsletter'] );
		$back       = isset( $_POST['return'] ) ? sanitize_key( wp_unslash( $_POST['return'] ) ) : '';

		if ( ! is_email( $email ) ) {
			Page::flash( array( 'error' => __( 'Enter a valid email address, so alerts can reach you.', 'baltoro-secure-my-site' ) ) );
			self::go( wp_get_referer() ? wp_get_referer() : self::page_url( $back ) );
		}

		$payload = SiteInfo::collect( $extensions ) + array(
			'name'    => substr( $name, 0, 100 ),
			'email'   => $email,
			'consent' => self::CONSENT,
		);
		if ( $newsletter ) {
			$payload['newsletter'] = true;
		}
		$key = Client::connect( $payload );
		if ( null === $key ) {
			Page::flash( array( 'error' => __( 'BaltoroTech could not be reached, so nothing was saved. Try again in a few minutes, or press Skip.', 'baltoro-secure-my-site' ) ) );
			self::go( wp_get_referer() ? wp_get_referer() : self::page_url( $back ) );
		}

		Account::forget();
		Account::save(
			array(
				'site_id'      => $key['site_id'],
				'secret'       => $key['secret'],
				'name'         => $payload['name'],
				'email'        => $email,
				'connected_at' => time(),
				'consent'      => self::CONSENT,
				'extensions'   => $extensions,
				'sent_name'    => $payload['name'],
				'sent_email'   => $email,
			)
		);
		self::mark(
			array(
				'at'  => time(),
				'how' => 'allow',
			)
		);
		self::schedule();
		$sent = EmailCheck::start( get_current_user_id(), $email, time() );
		Page::flash(
			$sent
				/* translators: %s: email address. */
				? array( 'success' => sprintf( __( 'Your site is connected. We sent a 6-digit code to %s to check the address.', 'baltoro-secure-my-site' ), $email ) )
				: array( 'error' => __( 'Your site is connected, but this site could not send the email with your code. Send it through BaltoroTech below in two minutes, or set up an SMTP plugin.', 'baltoro-secure-my-site' ) )
		);
		self::go( self::page_url( $back ) );
	}

	/**
	 * Skip: nothing is sent, and the opt-in doesn't come back.
	 */
	public static function handle_skip(): void {
		self::guard();
		check_admin_referer( self::SKIP );
		self::mark(
			array(
				'at'  => time(),
				'how' => 'skip',
			)
		);
		self::go( self::return_url( Page::SLUG ) );
	}

	/**
	 * A typed code.
	 */
	public static function handle_code(): void {
		self::guard();
		check_admin_referer( self::CODE );
		$code   = isset( $_POST['swph_code'] ) ? sanitize_text_field( wp_unslash( $_POST['swph_code'] ) ) : '';
		$result = EmailCheck::check( $code, get_current_user_id(), time() );
		$text   = array(
			'ok'      => __( 'Your email address is confirmed. Security alerts will reach you there.', 'baltoro-secure-my-site' ),
			'wrong'   => __( 'That code is not right. Check the latest email and try again.', 'baltoro-secure-my-site' ),
			'locked'  => __( 'Too many wrong codes. Send a new code and try again.', 'baltoro-secure-my-site' ),
			'expired' => __( 'That code has expired. Send a new code.', 'baltoro-secure-my-site' ),
			'none'    => __( 'Send a code first.', 'baltoro-secure-my-site' ),
			'failed'  => __( 'BaltoroTech could not be reached to check the code. Try again in a minute.', 'baltoro-secure-my-site' ),
		);
		Page::flash( array( 'ok' === $result ? 'success' : 'error' => $text[ $result ] ?? $text['wrong'] ) );
		self::go( self::page_url( isset( $_POST['return'] ) ? sanitize_key( wp_unslash( $_POST['return'] ) ) : '' ) );
	}

	/**
	 * Send a new code from this site.
	 */
	public static function handle_resend(): void {
		self::guard();
		check_admin_referer( self::RESEND );
		$account = Account::get();
		$pending = is_array( $account['code'] ) ? $account['code'] : array();
		if ( time() - (int) ( $pending['sent_at'] ?? 0 ) < MINUTE_IN_SECONDS ) {
			Page::flash( array( 'error' => __( 'A code was sent less than a minute ago. Wait a moment, then try again.', 'baltoro-secure-my-site' ) ) );
		} elseif ( Account::is_connected() && EmailCheck::start( get_current_user_id(), (string) $account['email'], time() ) ) {
			/* translators: %s: email address. */
			Page::flash( array( 'success' => sprintf( __( 'We sent a new code to %s.', 'baltoro-secure-my-site' ), $account['email'] ) ) );
		} else {
			Page::flash( array( 'error' => __( 'This site could not send the email. Send it through BaltoroTech instead, or set up an SMTP plugin.', 'baltoro-secure-my-site' ) ) );
		}
		self::go( self::page_url( isset( $_POST['return'] ) ? sanitize_key( wp_unslash( $_POST['return'] ) ) : '' ) );
	}

	/**
	 * Send the code through BaltoroTech's mail service.
	 */
	public static function handle_ses(): void {
		self::guard();
		check_admin_referer( self::SES );
		$result = EmailCheck::fallback_ready( time() ) ? EmailCheck::send_through_baltorotech( time() ) : 'early';
		$text   = array(
			/* translators: %s: email address. */
			'sent'        => sprintf( __( 'BaltoroTech sent a code to %s. Enter it below.', 'baltoro-secure-my-site' ), Account::email() ),
			'unavailable' => __( 'Our mail service isn\'t available yet. Check your spam folder, or set up an SMTP plugin.', 'baltoro-secure-my-site' ),
			'limit'       => __( 'Too many codes were sent today. Try again tomorrow.', 'baltoro-secure-my-site' ),
			'failed'      => __( 'BaltoroTech could not be reached. Try again in a few minutes.', 'baltoro-secure-my-site' ),
			'early'       => __( 'Give the first email two minutes to arrive, then try again.', 'baltoro-secure-my-site' ),
		);
		Page::flash( array( 'sent' === $result ? 'success' : 'error' => $text[ $result ] ) );
		self::go( self::page_url( isset( $_POST['return'] ) ? sanitize_key( wp_unslash( $_POST['return'] ) ) : '' ) );
	}

	/**
	 * Settings: name, email and the plugins and themes list.
	 */
	public static function handle_save(): void {
		self::guard();
		check_admin_referer( self::SAVE );
		$back = Page::url( Page::SETTINGS ) . '#swph-connection';
		if ( ! Account::is_connected() ) {
			self::go( $back );
		}
		$name  = isset( $_POST['swph_name'] ) ? substr( sanitize_text_field( wp_unslash( $_POST['swph_name'] ) ), 0, 100 ) : Account::name();
		$email = isset( $_POST['swph_email'] ) ? sanitize_email( wp_unslash( $_POST['swph_email'] ) ) : Account::email();
		if ( ! is_email( $email ) ) {
			Page::flash( array( 'error' => __( 'Enter a valid email address.', 'baltoro-secure-my-site' ) ) );
			self::go( $back );
		}
		$changed = strtolower( $email ) !== strtolower( Account::email() );
		Account::save(
			array(
				'name'       => $name,
				'email'      => $email,
				'extensions' => ! empty( $_POST['swph_extensions'] ),
			)
		);
		self::beat();
		if ( $changed ) {
			EmailCheck::start( get_current_user_id(), $email, time() );
			/* translators: %s: email address. */
			Page::flash( array( 'success' => sprintf( __( 'Saved. We sent a code to %s to check the new address.', 'baltoro-secure-my-site' ), $email ) ) );
			self::go( self::page_url( Page::SETTINGS ) );
		}
		Page::flash( array( 'success' => __( 'Saved.', 'baltoro-secure-my-site' ) ) );
		self::go( $back );
	}

	/**
	 * Disconnect: ask BaltoroTech to delete the site's details, then forget
	 * the key here even if that request fails.
	 */
	public static function handle_disconnect(): void {
		self::guard();
		check_admin_referer( self::DISCONNECT );
		$result = Account::is_connected() ? Client::request( 'POST', '/v1/disconnect' ) : array( 'status' => 0 );
		Account::forget();
		wp_clear_scheduled_hook( self::BEAT );
		Page::flash(
			200 === $result['status']
				? array( 'success' => __( 'Disconnected. BaltoroTech deleted this site\'s details.', 'baltoro-secure-my-site' ) )
				: array( 'success' => __( 'Disconnected. This site will not contact BaltoroTech again. BaltoroTech could not be reached just now; to have your details deleted, ask us on Security > Get help.', 'baltoro-secure-my-site' ) )
		);
		self::go( Page::url( Page::SETTINGS ) . '#swph-connection' );
	}

	/**
	 * Dismiss the dashboard card for good.
	 */
	public static function handle_card(): void {
		self::guard();
		check_admin_referer( self::CARD );
		self::mark( array( 'card' => 'dismissed' ) );
		self::go( Page::url( Page::SLUG ) );
	}

	/**
	 * Keep the weekly heartbeat in step with the account, on the main site only.
	 */
	public static function sync_schedule(): void {
		if ( is_multisite() && ! is_main_site() ) {
			return;
		}
		$next = wp_next_scheduled( self::BEAT );
		if ( Account::is_connected() && ! $next ) {
			self::schedule();
		} elseif ( ! Account::is_connected() && $next ) {
			wp_clear_scheduled_hook( self::BEAT );
		}
	}

	/**
	 * Schedule the heartbeat at a random time in the coming week, so sites
	 * don't all call at once.
	 */
	private static function schedule(): void {
		if ( ! wp_next_scheduled( self::BEAT ) ) {
			wp_schedule_event( time() + wp_rand( HOUR_IN_SECONDS, 7 * DAY_IN_SECONDS ), 'weekly', self::BEAT );
		}
	}

	/**
	 * The weekly heartbeat: the same site details as at connect, plus the name
	 * and email only if they changed since they were last sent.
	 */
	public static function beat(): void {
		self::send_beat( null );
	}

	/**
	 * Send the heartbeat.
	 *
	 * @param array|null $checks Score checks, or null to run them.
	 */
	public static function send_beat( ?array $checks ): void {
		if ( ! Account::is_connected() ) {
			wp_clear_scheduled_hook( self::BEAT );
			return;
		}
		$account = Account::get();
		$body    = SiteInfo::collect( (bool) $account['extensions'], $checks ) + array( 'consent' => (string) $account['consent'] );
		if ( $account['name'] !== $account['sent_name'] ) {
			$body['name'] = (string) $account['name'];
		}
		if ( $account['email'] !== $account['sent_email'] ) {
			$body['email'] = (string) $account['email'];
		}
		$result = Client::request( 'POST', '/v1/heartbeat', $body );
		if ( 200 === $result['status'] ) {
			Account::save(
				array(
					'last_beat'  => time(),
					'sent_name'  => $account['name'],
					'sent_email' => $account['email'],
				)
			);
		}
	}

	/**
	 * Tell BaltoroTech the plugin was deactivated, reactivated or uninstalled.
	 * Never waits for the reply.
	 *
	 * @param string $event 'deactivated', 'reactivated' or 'uninstalled'.
	 */
	public static function event( string $event ): void {
		if ( in_array( $event, array( 'deactivated', 'reactivated', 'uninstalled' ), true ) && Account::is_connected() ) {
			Client::request( 'POST', '/v1/event', array( 'event' => $event ), 3, false );
		}
	}

	/**
	 * Deactivation: say so and stop the heartbeat.
	 */
	public static function deactivated(): void {
		wp_clear_scheduled_hook( self::BEAT );
		if ( Account::is_connected() ) {
			self::event( 'deactivated' );
			Account::save( array( 'deactivated' => true ) );
		}
	}

	/**
	 * Activation after a deactivation: say so.
	 */
	public static function activated(): void {
		if ( Account::is_connected() && Account::get()['deactivated'] ) {
			self::event( 'reactivated' );
			Account::save( array( 'deactivated' => false ) );
		}
	}
}
