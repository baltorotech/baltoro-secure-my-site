<?php
/**
 * A short "what's new" notice after the plugin updates.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Firewall\Firewall;
use SWPH\Firewall\SelfCheck;
use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * After an update to a version that has notes, people who manage the plugin
 * see one notice saying what changed, with links to the screens it is about.
 *
 * - Shows only after an update, never after a first install (the setup
 *   screen covers that), and only on the dashboard, the Plugins and Updates
 *   screens and the plugin's own pages.
 * - Each person dismisses it once; it also stops by itself 30 days after the
 *   update, and the next version's notes replace it.
 * - Nothing is sent anywhere.
 *
 * Every release adds its entry to notes(): the version, one or two plain
 * sentences, and up to three links to plugin screens.
 */
final class WhatsNew implements Module {

	/**
	 * Network-wide option: the last version this site has run, and the update
	 * waiting to be announced.
	 */
	const OPTION = 'swph_whats_new';

	/**
	 * User meta: the version whose notice the user dismissed.
	 */
	const DISMISSED = 'swph_whats_new_dismissed';

	/**
	 * Form action for Dismiss.
	 */
	const ACTION = 'swph_whats_new_dismiss';

	/**
	 * Days the notice stays up unless dismissed.
	 */
	const DAYS = 30;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( 'admin_init', array( __CLASS__, 'track' ) );
		add_action( 'admin_notices', array( __CLASS__, 'render' ) );
		add_action( 'network_admin_notices', array( __CLASS__, 'render' ) );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle_dismiss' ) );
	}

	/**
	 * Release notes, newest first. Add an entry with every release.
	 *
	 * @return array<string,array{text:string,links:array<string,string>,firewall?:bool}> Version to text, links (page slug to label) and whether to offer the firewall's one-click button while it isn't blocking.
	 */
	public static function notes(): array {
		return array(
			'1.3.2' => array(
				'text'  => __( '1.3.2 checks more of your site. The malware scan now also looks inside your database for known signs of malicious code, and the activity log records more changes to your content, menus, settings and security.', 'baltoro-secure-my-site' ),
				'links' => array(
					'swph-malware'  => __( 'Run a malware scan', 'baltoro-secure-my-site' ),
					'swph-activity' => __( 'Open the activity log', 'baltoro-secure-my-site' ),
				),
			),
			'1.3.1' => array(
				'text'  => __( '1.3.1 adds an activity log: see who logged in and which accounts, plugins, themes and security settings changed in the last 30 days. The malware scan raises fewer false alarms, and closing the REST API to visitors no longer blocks PayPal and WooPayments payment confirmations.', 'baltoro-secure-my-site' ),
				'links' => array(
					'swph-activity' => __( 'Open the activity log', 'baltoro-secure-my-site' ),
					'swph-malware'  => __( 'Run a malware scan', 'baltoro-secure-my-site' ),
				),
			),
			'1.3.0' => array(
				'text'  => __( '1.3.0 adds an optional CAPTCHA (Cloudflare Turnstile, with your own free keys) on login and your forms, and warns you when an installed plugin or theme has a known security flaw. Every failed check now names the problem, with more one-click fixes, and the dashboard widget leads with what the firewall blocked this week. The CAPTCHA and vulnerability alerts are off until you turn them on.', 'baltoro-secure-my-site' ),
				'links' => array(
					'swph-settings' => __( 'Set up the CAPTCHA', 'baltoro-secure-my-site' ),
					'swph-vulns'    => __( 'See vulnerability alerts', 'baltoro-secure-my-site' ),
					'swph'          => __( 'Open the dashboard', 'baltoro-secure-my-site' ),
				),
			),
			'1.2.1' => array(
				'text'     => __( '1.2.1 stands up to attacks. The firewall now reads the whole request and blocks more WordPress-specific attacks and dangerous uploads, the malware scan catches more, and you can refuse passwords found in data breaches. Some of these checks are off until you turn them on, so your security score may dip until you do. If your firewall is off, you can turn it on here with one click.', 'baltoro-secure-my-site' ),
				'firewall' => true,
				'links'    => array(
					'swph-firewall'  => __( 'Open the firewall', 'baltoro-secure-my-site' ),
					'swph-hardening' => __( 'Turn on the password check', 'baltoro-secure-my-site' ),
					'swph-malware'   => __( 'Run a malware scan', 'baltoro-secure-my-site' ),
				),
			),
			'1.2.0' => array(
				'text'  => __( 'Baltoro Secure My Site 1.2 adds a firewall that blocks attacks before WordPress acts on them, and a malware scan for backdoors and hidden PHP files. Both are off until you turn them on. Connect your site to get email alerts about threats and rule updates; it\'s optional.', 'baltoro-secure-my-site' ),
				'links' => array(
					'swph-firewall' => __( 'Set up the firewall', 'baltoro-secure-my-site' ),
					'swph-malware'  => __( 'Run a malware scan', 'baltoro-secure-my-site' ),
					'swph-connect'  => __( 'Connect your site', 'baltoro-secure-my-site' ),
				),
			),
		);
	}

	/**
	 * Notice that the plugin was updated. Runs on admin_init, so an update by
	 * any route (Plugins screen, auto-update, WP-CLI, FTP) is caught the next
	 * time someone opens wp-admin.
	 */
	public static function track(): void {
		self::seen( SWPH_VERSION, time() );
	}

	/**
	 * Record that this version runs, and queue its notes after an update.
	 *
	 * @param string $current Running version.
	 * @param int    $now     Unix time.
	 */
	public static function seen( string $current, int $now ): void {
		$state = self::state();
		$last  = (string) ( $state['last'] ?? '' );
		if ( $current === $last ) {
			return;
		}
		if ( '' === $last ) {
			// First run of a version with this notice: an update if the plugin
			// was here before (it stores its version on activation).
			$last = (string) get_option( \SWPH\Activator::VERSION_OPTION, '' );
		}
		$state['last'] = $current;
		// Only versions with notes announce themselves; a patch release
		// without any leaves the last notice as it was.
		if ( '' !== $last && version_compare( $current, $last, '>' ) && isset( self::notes()[ $current ] ) ) {
			$state['show'] = $current;
			$state['at']   = $now;
		}
		update_site_option( self::OPTION, $state );
	}

	/**
	 * The version to announce to the current user now, or ''.
	 */
	public static function pending(): string {
		if ( ! current_user_can( Page::capability() ) ) {
			return '';
		}
		$state = self::state();
		$show  = (string) ( $state['show'] ?? '' );
		if ( '' === $show || ! isset( self::notes()[ $show ] ) ) {
			return '';
		}
		if ( time() - (int) ( $state['at'] ?? 0 ) > self::DAYS * DAY_IN_SECONDS ) {
			return '';
		}
		if ( get_user_meta( get_current_user_id(), self::DISMISSED, true ) === $show ) {
			return '';
		}
		return $show;
	}

	/**
	 * Show the notice.
	 */
	public static function render(): void {
		if ( ! Page::notice_screen( array( 'dashboard', 'dashboard-network', 'plugins', 'plugins-network', 'update-core', 'update-core-network' ) ) ) {
			return;
		}
		$version = self::pending();
		if ( '' === $version ) {
			return;
		}
		$note  = self::notes()[ $version ];
		$offer = ! empty( $note['firewall'] ) && Settings::module_enabled( 'firewall' ) && ! Plugin::in_recovery_mode() && 'on' !== Firewall::mode();
		$links = array();
		foreach ( $note['links'] as $slug => $label ) {
			if ( Page::CONNECT === $slug && \SWPH\Connect\Account::disabled() ) {
				continue;
			}
			$links[] = '<a class="button' . ( array() === $links && ! $offer ? ' button-primary' : '' ) . '" href="' . esc_url( Page::url( (string) $slug ) ) . '">' . esc_html( $label ) . '</a>';
		}
		$dismiss = wp_nonce_url(
			add_query_arg(
				array(
					'action'  => self::ACTION,
					'version' => rawurlencode( $version ),
				),
				admin_url( 'admin-post.php' )
			),
			self::ACTION
		);
		echo '<div class="notice notice-info swph-whats-new" data-testid="swph-whats-new" data-version="' . esc_attr( $version ) . '">';
		/* translators: %s: plugin version. */
		echo '<p><strong>' . esc_html( sprintf( __( 'New in Baltoro Secure My Site %s', 'baltoro-secure-my-site' ), $version ) ) . '</strong></p>';
		echo '<p>' . esc_html( $note['text'] ) . '</p>';
		echo '<div class="swph-whats-new__actions" style="display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;margin:0 0 12px">';
		if ( $offer ) {
			SelfCheck::button( 'on', __( 'Turn on the firewall', 'baltoro-secure-my-site' ), 'button-primary' );
		}
		echo implode( '', $links ) . '<a href="' . esc_url( $dismiss ) . '" data-testid="swph-whats-new-dismiss">' . esc_html__( 'Dismiss', 'baltoro-secure-my-site' ) . '</a></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Links are escaped above.
		echo '</div>';
	}

	/**
	 * Dismiss for the current user, then go back.
	 */
	public static function handle_dismiss(): void {
		check_admin_referer( self::ACTION );
		if ( ! current_user_can( Page::capability() ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
		$version = isset( $_GET['version'] ) ? sanitize_text_field( wp_unslash( $_GET['version'] ) ) : '';
		if ( isset( self::notes()[ $version ] ) ) {
			update_user_meta( get_current_user_id(), self::DISMISSED, $version );
		}
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : ( Settings::is_network() ? network_admin_url() : admin_url() ) );
		exit;
	}

	/**
	 * Stored state.
	 *
	 * @return array<string,mixed>
	 */
	private static function state(): array {
		$state = get_site_option( self::OPTION, array() );
		return is_array( $state ) ? $state : array();
	}
}
