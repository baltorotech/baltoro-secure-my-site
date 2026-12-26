<?php
/**
 * The Security menu: dashboard, hardening switches and settings.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Hardening\AutoUpdates;
use SWPH\Module;
use SWPH\Playground;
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
	 * Menu slug of the firewall page.
	 */
	const FIREWALL = 'swph-firewall';

	/**
	 * Menu slug of the malware scan page.
	 */
	const MALWARE = 'swph-malware';

	/**
	 * Menu slug of the known flaws page.
	 */
	const VULNS = 'swph-vulns';

	/**
	 * Menu slug of the activity log.
	 */
	const ACTIVITY = 'swph-activity';

	/**
	 * Menu slug of the hidden Connect page.
	 */
	const CONNECT = 'swph-connect';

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
		Brand::register();
		add_action( Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_post_swph_reset', array( $this, 'handle_reset' ) );
		add_action( 'admin_post_swph_network', array( $this, 'handle_network' ) );
		add_action( 'admin_post_swph_auto_update', array( $this, 'handle_auto_update' ) );
		add_action( 'admin_notices', array( $this, 'proxy_notice' ) );
		add_action( 'admin_notices', array( $this, 'playground_notice' ) );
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
	 * @param array<string,string> $message Type ('success', 'warning' or 'error') to text.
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
			printf( '<div class="notice notice-%1$s"><p>%2$s</p></div>', in_array( $type, array( 'error', 'warning' ), true ) ? esc_attr( $type ) : 'success', esc_html( (string) $text ) );
		}
	}

	/**
	 * Styles for our pages only.
	 *
	 * @param string $hook Admin page hook.
	 */
	public function styles( $hook ): void {
		// Our pages, plus the profile screens that carry the two-factor section.
		if ( false === strpos( (string) $hook, self::SLUG ) && ! in_array( (string) $hook, array( 'profile.php', 'user-edit.php' ), true ) ) {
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
			Brand::NAME,
			Brand::menu_label(),
			self::capability(),
			self::SLUG,
			array( $this, 'render' ),
			Brand::MENU_ICON,
			80
		);
		add_submenu_page( self::SLUG, __( 'Dashboard', 'baltoro-secure-my-site' ), __( 'Dashboard', 'baltoro-secure-my-site' ), self::capability(), self::SLUG, array( $this, 'render' ) );
		add_submenu_page( self::SLUG, __( 'Hardening', 'baltoro-secure-my-site' ), __( 'Hardening', 'baltoro-secure-my-site' ), self::capability(), self::HARDENING, array( $this->hardening, 'render' ) );
		add_submenu_page( self::SLUG, __( 'Settings', 'baltoro-secure-my-site' ), __( 'Settings', 'baltoro-secure-my-site' ), self::capability(), self::SETTINGS, array( $this, 'render_settings' ), 30 );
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
		echo '<div class="wrap swph"><h1>' . esc_html__( 'Settings', 'baltoro-secure-my-site' ) . '</h1>';
		self::render_flash();
		if ( isset( $_GET['swph_reset'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
			echo '<div class="notice notice-success"><p>' . esc_html__( 'All settings were reset to their defaults.', 'baltoro-secure-my-site' ) . '</p></div>';
		}
		if ( isset( $_GET['swph_saved'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
			echo '<div class="notice notice-success"><p>' . esc_html__( 'Settings saved.', 'baltoro-secure-my-site' ) . '</p></div>';
		}
		$this->render_network();
		CaptchaSettings::render();
		$this->render_updates();
		\SWPH\Connect\Screen::settings_section();
		\SWPH\Badge::settings_section();
		echo Help::heading( 'h2', __( 'Start over', 'baltoro-secure-my-site' ), 'undo-and-rollback', 'start-over', 'settings', 'swph-reset' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="swph-danger" data-testid="swph-reset-form">';
		echo '<input type="hidden" name="action" value="swph_reset" />';
		wp_nonce_field( 'swph_reset' );
		echo '<p>' . esc_html__( 'Puts every security setting back to how it was when the plugin was installed: hardening switches, login limits, the custom login address and the addresses on this page. Rules already written to .htaccess or wp-config.php stay, and so do two-factor setups and approvals.', 'baltoro-secure-my-site' ) . '</p>';
		echo '<p><label><input type="checkbox" name="swph_reset_confirm" value="1" required data-testid="swph-reset-confirm" /> ' . esc_html__( 'I understand my security settings will be reset', 'baltoro-secure-my-site' ) . '</label></p>';
		submit_button( __( 'Reset all settings to defaults', 'baltoro-secure-my-site' ), 'secondary', 'submit', false );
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
	 * Explain the Live Preview demo, so its limits don't read as faults.
	 */
	public function playground_notice(): void {
		if ( ! Playground::is() || ! self::notice_screen( array( 'dashboard', 'profile' ) ) ) {
			return;
		}
		printf(
			'<div class="notice notice-info"><p><strong>%s</strong> %s</p></div>',
			esc_html__( 'You are trying the plugin in a demo site that runs in your browser.', 'baltoro-secure-my-site' ),
			esc_html__( 'Nothing here touches a real site, and it resets when you close the tab. The demo can\'t send email or use .htaccess rules, and its files are not a real host\'s, so those checks are skipped. Try the one-step setup, the hardening switches and two-factor login with your authenticator app.', 'baltoro-secure-my-site' )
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

		echo Help::heading( 'h2', __( 'Visitor addresses', 'baltoro-secure-my-site' ), 'cloudflare-real-visitor-ip', '', 'settings', 'swph-network' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="swph_network" />';
		wp_nonce_field( 'swph_network' );
		echo '<table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Proxy or CDN', 'baltoro-secure-my-site' ) . '</th><td><fieldset><legend class="screen-reader-text">' . esc_html__( 'Proxy or CDN', 'baltoro-secure-my-site' ) . '</legend>';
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

		echo '<tr><th scope="row"><label for="swph_allow">' . esc_html__( 'Never lock out', 'baltoro-secure-my-site' ) . '</label> ' . Help::icon( 'limit-login-attempts', __( 'Never lock out', 'baltoro-secure-my-site' ), 'never-lock-out', 'settings' ) . '</th><td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		echo '<textarea id="swph_allow" name="swph_allow" rows="3" class="large-text code">' . esc_textarea( implode( "\n", (array) Settings::get( 'login_allowlist', array() ) ) ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'Your own addresses or ranges, one per line. Failed logins from them are not limited.', 'baltoro-secure-my-site' ) . '</p></td></tr></table>';
		submit_button( __( 'Save', 'baltoro-secure-my-site' ), 'primary', 'submit', true, array( 'data-testid' => 'swph-settings-save' ) );
		echo '</form>';
	}

	/**
	 * This plugin's automatic updates.
	 */
	private function render_updates(): void {
		echo Help::heading( 'h2', __( 'Updates', 'baltoro-secure-my-site' ), 'plugin-auto-updates', '', 'settings', 'swph-updates' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		if ( ! AutoUpdates::allowed() ) {
			echo '<p class="description">' . esc_html__( 'Automatic plugin updates are switched off on this site, by wp-config.php or a plugin. Update this plugin from the Plugins screen when a new version comes out.', 'baltoro-secure-my-site' ) . '</p>';
			return;
		}
		if ( ! AutoUpdates::can_change() ) {
			echo '<p class="description">' . esc_html__( 'On a multisite network, only a network administrator can change automatic updates.', 'baltoro-secure-my-site' ) . '</p>';
			return;
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="swph_auto_update" />';
		wp_nonce_field( 'swph_auto_update' );
		echo '<table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Automatic updates', 'baltoro-secure-my-site' ) . '</th><td>';
		printf(
			'<label><input type="checkbox" name="swph_auto_update" value="1" %1$s data-testid="swph-auto-update" /> %2$s</label>',
			checked( AutoUpdates::own_on(), true, false ),
			esc_html( AutoUpdates::label() )
		);
		echo '<p class="description">' . esc_html__( 'WordPress installs new versions of this plugin soon after they come out, and emails you when it does. Security fixes reach your site without waiting for you. This is the same switch as "Enable auto-updates" on the Plugins screen.', 'baltoro-secure-my-site' ) . '</p>';
		echo '</td></tr></table>';
		submit_button( __( 'Save', 'baltoro-secure-my-site' ), 'primary', 'submit', true, array( 'data-testid' => 'swph-auto-update-save' ) );
		echo '</form>';
	}

	/**
	 * Save this plugin's automatic updates.
	 */
	public function handle_auto_update(): void {
		if ( ! current_user_can( self::capability() ) || ! AutoUpdates::can_change() || ! AutoUpdates::allowed() ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
		check_admin_referer( 'swph_auto_update' );
		AutoUpdates::set( ! empty( $_POST['swph_auto_update'] ) );
		wp_safe_redirect( add_query_arg( 'swph_saved', '1', self::url( self::SETTINGS ) . '#swph-updates' ) );
		exit;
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
		if ( empty( $_POST['swph_reset_confirm'] ) ) {
			self::flash( array( 'error' => __( 'Nothing was reset. Tick the box to confirm, then press the button again.', 'baltoro-secure-my-site' ) ) );
			wp_safe_redirect( self::url( self::SETTINGS ) . '#swph-reset' );
			exit;
		}
		Settings::reset();
		wp_safe_redirect( add_query_arg( 'swph_reset', '1', self::url( self::SETTINGS ) ) );
		exit;
	}
}
