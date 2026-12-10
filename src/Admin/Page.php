<?php
/**
 * The Security menu: dashboard, hardening switches and settings.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Module;
use SWPH\Request;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Registers the Security menu and its pages.
 */
final class Page implements Module {

	/**
	 * Menu slug of the dashboard.
	 */
	const SLUG = 'swph';

	/**
	 * Menu slug of the hardening switches.
	 */
	const HARDENING = 'swph-hardening';

	/**
	 * Menu slug of the settings page.
	 */
	const SETTINGS = 'swph-settings';

	/**
	 * Dashboard.
	 *
	 * @var Dashboard
	 */
	private $dashboard;

	/**
	 * Hardening page.
	 *
	 * @var HardeningPage
	 */
	private $hardening;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		$this->dashboard = new Dashboard();
		$this->hardening = new HardeningPage();
		$this->dashboard->register();
		$this->hardening->register();
		add_action( Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_post_swph_reset', array( $this, 'handle_reset' ) );
		add_action( 'admin_post_swph_network', array( $this, 'handle_network' ) );
		add_action( 'admin_notices', array( $this, 'proxy_notice' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'styles' ) );
	}

	/**
	 * Address of one of our pages.
	 *
	 * @param string $slug Menu slug.
	 */
	public static function url( string $slug ): string {
		return ( Settings::is_network() ? network_admin_url( 'admin.php' ) : admin_url( 'admin.php' ) ) . '?page=' . rawurlencode( $slug );
	}

	/**
	 * Stop a form handler unless the user may manage the plugin.
	 */
	public static function guard(): void {
		if ( ! current_user_can( self::capability() ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
	}

	/**
	 * Keep a message for the next page this user sees.
	 *
	 * @param array<string,string> $message Type ('success' or 'error') to text.
	 */
	public static function flash( array $message ): void {
		set_transient( 'swph_flash_' . get_current_user_id(), $message, 5 * MINUTE_IN_SECONDS );
	}

	/**
	 * Show and forget the kept message.
	 */
	public static function render_flash(): void {
		$key     = 'swph_flash_' . get_current_user_id();
		$message = get_transient( $key );
		if ( ! is_array( $message ) ) {
			return;
		}
		delete_transient( $key );
		foreach ( $message as $type => $text ) {
			printf( '<div class="notice notice-%1$s"><p>%2$s</p></div>', 'error' === $type ? 'error' : 'success', esc_html( (string) $text ) );
		}
	}

	/**
	 * Styles for our pages only.
	 *
	 * @param string $hook Admin page hook.
	 */
	public function styles( $hook ): void {
		if ( false === strpos( (string) $hook, self::SLUG ) ) {
			return;
		}
		wp_enqueue_style( 'swph-admin', plugins_url( 'assets/css/admin.css', SWPH_FILE ), array(), SWPH_VERSION );
	}

	/**
	 * Capability needed to manage the plugin.
	 */
	public static function capability(): string {
		return Settings::is_network() ? 'manage_network_options' : 'manage_options';
	}

	/**
	 * Whether the current admin screen may show one of our notices.
	 *
	 * Notices stay on our own pages plus the few screens where they matter, so the
	 * plugin never fills the whole dashboard with messages.
	 *
	 * @param string[] $extra Core screen IDs besides our own pages, such as 'dashboard' or 'profile'.
	 */
	public static function notice_screen( array $extra = array() ): bool {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen ) {
			return false;
		}
		$id = (string) $screen->id;
		if ( false !== strpos( $id, '_page_' . self::SLUG ) ) {
			return true;
		}
		foreach ( $extra as $core ) {
			if ( $id === $core || $id === $core . '-network' ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Add the menu page.
	 */
	public function menu(): void {
		add_menu_page(
			__( 'Security', 'baltoro-secure-my-site' ),
			__( 'Security', 'baltoro-secure-my-site' ),
			self::capability(),
			self::SLUG,
			array( $this, 'render' ),
			'dashicons-shield',
			80
		);
		add_submenu_page( self::SLUG, __( 'Security dashboard', 'baltoro-secure-my-site' ), __( 'Dashboard', 'baltoro-secure-my-site' ), self::capability(), self::SLUG, array( $this, 'render' ) );
		add_submenu_page( self::SLUG, __( 'Hardening', 'baltoro-secure-my-site' ), __( 'Hardening', 'baltoro-secure-my-site' ), self::capability(), self::HARDENING, array( $this->hardening, 'render' ) );
		add_submenu_page( self::SLUG, __( 'Security settings', 'baltoro-secure-my-site' ), __( 'Settings', 'baltoro-secure-my-site' ), self::capability(), self::SETTINGS, array( $this, 'render_settings' ), 30 );
	}

	/**
	 * Render the dashboard.
	 */
	public function render(): void {
		if ( ! current_user_can( self::capability() ) ) {
			return;
		}
		$this->dashboard->render();
	}

	/**
	 * Render the settings page.
	 */
	public function render_settings(): void {
		if ( ! current_user_can( self::capability() ) ) {
			return;
		}
		echo '<div class="wrap"><h1>' . esc_html__( 'Security settings', 'baltoro-secure-my-site' ) . '</h1>';
		if ( isset( $_GET['swph_reset'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
			echo '<div class="notice notice-success"><p>' . esc_html__( 'All settings were reset to their defaults.', 'baltoro-secure-my-site' ) . '</p></div>';
		}
		if ( isset( $_GET['swph_saved'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
			echo '<div class="notice notice-success"><p>' . esc_html__( 'Settings saved.', 'baltoro-secure-my-site' ) . '</p></div>';
		}
		$this->render_network();
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="swph_reset" />';
		wp_nonce_field( 'swph_reset' );
		submit_button( __( 'Reset all settings to defaults', 'baltoro-secure-my-site' ), 'secondary' );
		echo '</form></div>';
	}

	/**
	 * Cloudflare's published address ranges (cloudflare.com/ips).
	 */
	const CLOUDFLARE = array(
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);

	/**
	 * Warn when the site seems to sit behind a proxy or CDN that isn't set up,
	 * because then every visitor shares the proxy's address and one attacker could
	 * get everyone locked out.
	 */
	public function proxy_notice(): void {
		if ( ! self::notice_screen( array( 'dashboard' ) ) || ! current_user_can( self::capability() ) || ! Request::proxy_unconfigured() ) {
			return;
		}
		printf(
			'<div class="notice notice-warning"><p>%s <a href="%s">%s</a></p></div>',
			esc_html__( 'Your site seems to be behind a proxy or CDN such as Cloudflare. Tell the security plugin about it, or visitors may share one address and get locked out together.', 'baltoro-secure-my-site' ),
			esc_url( self::url( self::SETTINGS ) . '#swph-network' ),
			esc_html__( 'Set up now', 'baltoro-secure-my-site' )
		);
	}

	/**
	 * Proxy and allow list settings.
	 */
	private function render_network(): void {
		$header  = (string) Settings::get( 'ip_header', '' );
		$proxies = (array) Settings::get( 'trusted_proxies', array() );
		$mode    = '' === $header ? 'none' : ( 'HTTP_CF_CONNECTING_IP' === $header && array_values( $proxies ) === self::CLOUDFLARE ? 'cloudflare' : 'custom' );
		$remote  = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';

		echo '<h2 id="swph-network">' . esc_html__( 'Visitor addresses', 'baltoro-secure-my-site' ) . '</h2>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="swph_network" />';
		wp_nonce_field( 'swph_network' );
		echo '<table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Proxy or CDN', 'baltoro-secure-my-site' ) . '</th><td><fieldset>';
		$choices = array(
			'none'       => __( 'None: visitors connect straight to this server', 'baltoro-secure-my-site' ),
			'cloudflare' => __( 'Cloudflare', 'baltoro-secure-my-site' ),
			'custom'     => __( 'Another proxy or load balancer', 'baltoro-secure-my-site' ),
		);
		foreach ( $choices as $value => $label ) {
			echo '<label><input type="radio" name="swph_proxy" value="' . esc_attr( $value ) . '" ' . checked( $mode, $value, false ) . ' /> ' . esc_html( $label ) . '</label><br />';
		}
		echo '</fieldset>';
		/* translators: %s: IP address. */
		echo '<p class="description">' . esc_html( sprintf( __( 'This page reached the server from %s.', 'baltoro-secure-my-site' ), $remote ) ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="swph_header">' . esc_html__( 'Header with the real address', 'baltoro-secure-my-site' ) . '</label></th><td><select id="swph_header" name="swph_header">';
		foreach ( Request::PROXY_HEADERS as $option ) {
			echo '<option value="' . esc_attr( $option ) . '" ' . selected( $header, $option, false ) . '>' . esc_html( str_replace( '_', '-', substr( $option, 5 ) ) ) . '</option>';
		}
		echo '</select><p class="description">' . esc_html__( 'Only for "Another proxy".', 'baltoro-secure-my-site' ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="swph_proxies">' . esc_html__( 'Proxy addresses', 'baltoro-secure-my-site' ) . '</label></th><td>';
		echo '<textarea id="swph_proxies" name="swph_proxies" rows="4" class="large-text code">' . esc_textarea( 'custom' === $mode ? implode( "\n", $proxies ) : '' ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'Only for "Another proxy". One address or range per line, such as 10.0.0.0/8.', 'baltoro-secure-my-site' ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="swph_allow">' . esc_html__( 'Never lock out', 'baltoro-secure-my-site' ) . '</label></th><td>';
		echo '<textarea id="swph_allow" name="swph_allow" rows="3" class="large-text code">' . esc_textarea( implode( "\n", (array) Settings::get( 'login_allowlist', array() ) ) ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'Your own addresses or ranges, one per line. Failed logins from them are not limited.', 'baltoro-secure-my-site' ) . '</p></td></tr></table>';
		submit_button( __( 'Save', 'baltoro-secure-my-site' ) );
		echo '</form>';
	}

	/**
	 * Save the proxy and allow list settings.
	 */
	public function handle_network(): void {
		if ( ! current_user_can( self::capability() ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
		check_admin_referer( 'swph_network' );
		$mode = isset( $_POST['swph_proxy'] ) ? sanitize_key( wp_unslash( $_POST['swph_proxy'] ) ) : 'none';
		if ( 'cloudflare' === $mode ) {
			Settings::set( 'ip_header', 'HTTP_CF_CONNECTING_IP' );
			Settings::set( 'trusted_proxies', self::CLOUDFLARE );
		} elseif ( 'custom' === $mode ) {
			$header = isset( $_POST['swph_header'] ) ? sanitize_text_field( wp_unslash( $_POST['swph_header'] ) ) : '';
			Settings::set( 'ip_header', in_array( $header, Request::PROXY_HEADERS, true ) ? $header : 'HTTP_X_FORWARDED_FOR' );
			Settings::set( 'trusted_proxies', self::ranges( isset( $_POST['swph_proxies'] ) ? sanitize_textarea_field( wp_unslash( $_POST['swph_proxies'] ) ) : '' ) );
		} else {
			Settings::set( 'ip_header', '' );
			Settings::set( 'trusted_proxies', array() );
		}
		Settings::set( 'login_allowlist', self::ranges( isset( $_POST['swph_allow'] ) ? sanitize_textarea_field( wp_unslash( $_POST['swph_allow'] ) ) : '' ) );
		wp_safe_redirect( add_query_arg( 'swph_saved', '1', self::url( self::SETTINGS ) ) );
		exit;
	}

	/**
	 * Valid addresses and ranges from a textarea.
	 *
	 * @param string $text One per line.
	 * @return string[]
	 */
	public static function ranges( string $text ): array {
		$out = array();
		foreach ( preg_split( '/[\s,]+/', $text ) as $line ) {
			$line = trim( (string) $line );
			if ( '' !== $line && Request::valid_range( $line ) ) {
				$out[] = $line;
			}
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * Handle the reset form.
	 */
	public function handle_reset(): void {
		if ( ! current_user_can( self::capability() ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
		check_admin_referer( 'swph_reset' );
		Settings::reset();
		wp_safe_redirect( add_query_arg( 'swph_reset', '1', self::url( self::SETTINGS ) ) );
		exit;
	}
}
