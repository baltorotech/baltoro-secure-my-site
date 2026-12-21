<?php
/**
 * Browser push alerts: service worker, subscribe route and admin section.
 *
 * @package SWPH
 */

namespace SWPH\Push;

use SWPH\Admin\NotificationsPage;
use SWPH\Admin\Page;
use SWPH\Module;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Lets each admin turn on urgent security alerts in their own browsers. The
 * site signs and encrypts the alerts itself and posts them straight to the
 * browser maker's push service. Nothing goes to BaltoroTech.
 */
final class Push implements Module {

	/**
	 * Query variable that serves the service worker.
	 */
	const SW_QUERY = 'swph_push_sw';

	/**
	 * REST namespace and route.
	 */
	const REST_NAMESPACE = 'swph/v1';
	const REST_ROUTE     = '/push/subscribe';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		// SWPH_DISABLE_PUSH in wp-config.php stops all sending and hides the section.
		if ( ! Settings::module_enabled( 'push' ) ) {
			return;
		}
		if ( isset( $_GET[ self::SW_QUERY ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Serves a fixed public file.
			add_action( 'init', array( __CLASS__, 'serve_worker' ), 0 );
		}
		add_action( 'swph_security_event', array( Sender::class, 'on_event' ), 10, 2 );
		add_action( 'rest_api_init', array( __CLASS__, 'routes' ) );
		add_action( 'admin_post_swph_push_remove', array( __CLASS__, 'handle_remove' ) );
		add_action( 'admin_post_swph_push_test', array( __CLASS__, 'handle_test' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'scripts' ) );
	}

	/**
	 * Address of the service worker.
	 */
	public static function worker_url(): string {
		return home_url( '/?' . self::SW_QUERY . '=1' );
	}

	/**
	 * Send the service worker. The body is a fixed file; nothing from the
	 * request goes into it.
	 */
	public static function serve_worker(): void {
		$file = SWPH_DIR . 'assets/js/push-sw.js';
		if ( ! is_readable( $file ) ) {
			status_header( 404 );
			exit;
		}
		$scope = (string) wp_parse_url( admin_url( '/' ), PHP_URL_PATH );
		status_header( 200 );
		header( 'Content-Type: application/javascript; charset=utf-8' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Cache-Control: no-store' );
		header( 'Service-Worker-Allowed: ' . ( '' === $scope ? '/' : $scope ) );
		readfile( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- Fixed file shipped with the plugin.
		exit;
	}

	/**
	 * REST route that saves a browser's subscription.
	 */
	public static function routes(): void {
		register_rest_route(
			self::REST_NAMESPACE,
			self::REST_ROUTE,
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'rest_subscribe' ),
				'permission_callback' => static function () {
					return current_user_can( Page::capability() );
				},
				'args'                => array(
					'endpoint' => array(
						'type'     => 'string',
						'required' => true,
					),
					'p256dh'   => array(
						'type'     => 'string',
						'required' => true,
					),
					'auth'     => array(
						'type'     => 'string',
						'required' => true,
					),
				),
			)
		);
	}

	/**
	 * Check and store a subscription for the current user.
	 *
	 * @param \WP_REST_Request $request Request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public static function rest_subscribe( $request ) {
		$sub = Subscriptions::check( (string) $request['endpoint'], (string) $request['p256dh'], (string) $request['auth'] );
		if ( ! is_array( $sub ) ) {
			return new \WP_Error( 'swph_push_invalid', __( 'This browser sent a subscription the plugin does not accept.', 'baltoro-secure-my-site' ), array( 'status' => 400 ) );
		}
		Subscriptions::add( get_current_user_id(), $sub, time() );
		return new \WP_REST_Response( array( 'ok' => true ), 200 );
	}

	/**
	 * Remove one of the current user's browsers.
	 */
	public static function handle_remove(): void {
		Page::guard();
		check_admin_referer( 'swph_push_remove' );
		$id = isset( $_POST['swph_push_id'] ) ? sanitize_key( wp_unslash( $_POST['swph_push_id'] ) ) : '';
		if ( '' !== $id && Subscriptions::remove( get_current_user_id(), $id ) ) {
			Page::flash( array( 'success' => __( 'Browser alerts were turned off for that browser.', 'baltoro-secure-my-site' ) ) );
		}
		wp_safe_redirect( Page::url( NotificationsPage::SLUG ) . '#swph-push' );
		exit;
	}

	/**
	 * Send a test alert to the current user's browsers.
	 */
	public static function handle_test(): void {
		Page::guard();
		check_admin_referer( 'swph_push_test' );
		$sent = Sender::test( get_current_user_id() );
		if ( $sent > 0 ) {
			Page::flash( array( 'success' => __( 'Test alert sent. It should appear in a few seconds.', 'baltoro-secure-my-site' ) ) );
		} else {
			Page::flash( array( 'error' => __( 'The test alert could not be sent. Turn browser alerts off and on again on this browser, then try again.', 'baltoro-secure-my-site' ) ) );
		}
		wp_safe_redirect( Page::url( NotificationsPage::SLUG ) . '#swph-push' );
		exit;
	}

	/**
	 * Script for the alerts page.
	 *
	 * @param string $hook Admin page hook.
	 */
	public static function scripts( $hook ): void {
		if ( false === strpos( (string) $hook, NotificationsPage::SLUG ) || ! self::secure_admin() ) {
			return;
		}
		wp_enqueue_script( 'swph-push', plugins_url( 'assets/js/push.js', SWPH_FILE ), array(), SWPH_VERSION, true );
		wp_localize_script(
			'swph-push',
			'swphPush',
			array(
				'worker'    => self::worker_url(),
				'scope'     => admin_url( '/' ),
				'key'       => Vapid::public_key(),
				'rest'      => rest_url( self::REST_NAMESPACE . self::REST_ROUTE ),
				'nonce'     => wp_create_nonce( 'wp_rest' ),
				'working'   => __( 'Turning on...', 'baltoro-secure-my-site' ),
				'denied'    => __( 'This browser blocked notifications for this site. Allow them in the browser\'s site settings, then try again.', 'baltoro-secure-my-site' ),
				'failed'    => __( 'Browser alerts could not be turned on in this browser.', 'baltoro-secure-my-site' ),
				'nosupport' => __( 'This browser does not support push alerts. On iPhone and iPad, add the site to the Home Screen first.', 'baltoro-secure-my-site' ),
			)
		);
	}

	/**
	 * Whether the admin runs over HTTPS or on this computer, which browsers need for push.
	 */
	public static function secure_admin(): bool {
		if ( is_ssl() ) {
			return true;
		}
		$host = strtolower( (string) wp_parse_url( admin_url(), PHP_URL_HOST ) );
		return in_array( $host, array( 'localhost', '127.0.0.1', '[::1]' ), true ) || '.localhost' === substr( $host, -10 );
	}

	/**
	 * The push section of the alerts page.
	 */
	public static function render_section(): void {
		if ( ! Settings::module_enabled( 'push' ) ) {
			return;
		}
		$user = get_current_user_id();
		echo '<h2 id="swph-push">' . esc_html__( 'Browser alerts', 'baltoro-secure-my-site' ) . '</h2>';
		echo '<p>' . esc_html__( 'Get a notification on this computer or phone when something urgent happens: malware found, a new admin waiting for approval, a protection switched off, this plugin deactivated, or an attack in progress. At most one alert of each kind an hour.', 'baltoro-secure-my-site' ) . '</p>';
		echo '<p class="description">' . esc_html__( 'Alerts go from your site, encrypted, straight to your browser maker\'s push service (Google, Mozilla, Apple or Microsoft), which delivers them to your browser. Nothing goes to BaltoroTech.', 'baltoro-secure-my-site' ) . '</p>';

		if ( ! self::secure_admin() ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Browser alerts need your dashboard to open over HTTPS. Browsers only allow push notifications on secure sites. Switch your site to HTTPS, then come back to this page.', 'baltoro-secure-my-site' ) . '</p></div>';
		} else {
			echo '<p><button type="button" class="button button-primary" id="swph-push-on" data-testid="swph-push-on">' . esc_html__( 'Turn on browser alerts on this browser', 'baltoro-secure-my-site' ) . '</button></p>';
			echo '<p id="swph-push-status" role="status" aria-live="polite"></p>';
		}

		$subs = Subscriptions::for_user( $user );
		if ( array() === $subs ) {
			echo '<p>' . esc_html__( 'Browser alerts are not on for any of your browsers yet.', 'baltoro-secure-my-site' ) . '</p>';
			return;
		}
		echo '<h3>' . esc_html__( 'Your browsers with alerts on', 'baltoro-secure-my-site' ) . '</h3>';
		echo '<table class="widefat striped" data-testid="swph-push-list"><thead><tr><th>' . esc_html__( 'Browser', 'baltoro-secure-my-site' ) . '</th><th>' . esc_html__( 'Turned on', 'baltoro-secure-my-site' ) . '</th><th></th></tr></thead><tbody>';
		foreach ( $subs as $sub ) {
			echo '<tr><td>' . esc_html( Subscriptions::label( (string) $sub['endpoint'] ) ) . '</td>';
			echo '<td>' . esc_html( wp_date( (string) get_option( 'date_format' ), (int) ( $sub['added'] ?? 0 ) ) ) . '</td><td>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="swph_push_remove" />';
			echo '<input type="hidden" name="swph_push_id" value="' . esc_attr( Subscriptions::id( (string) $sub['endpoint'] ) ) . '" />';
			wp_nonce_field( 'swph_push_remove' );
			submit_button( __( 'Remove', 'baltoro-secure-my-site' ), 'secondary small', 'submit', false );
			echo '</form></td></tr>';
		}
		echo '</tbody></table>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="swph_push_test" />';
		wp_nonce_field( 'swph_push_test' );
		submit_button( __( 'Send a test alert', 'baltoro-secure-my-site' ), 'secondary', 'submit', true, array( 'data-testid' => 'swph-push-test' ) );
		echo '</form>';
	}
}
