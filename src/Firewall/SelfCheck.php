<?php
/**
 * Checks that the firewall lets the site's own pages through.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

use SWPH\Admin\Page;
use SWPH\Module;
use SWPH\Playground;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * New installs start with the firewall on, and existing sites can turn it on
 * with one button. Either way the site then asks itself for its home page,
 * its login page and a REST API address, as a visitor would. If the firewall
 * blocks one of them, or a request can't be made, the firewall goes to
 * watch-only and the owner is told why.
 *
 * - Only our own block page counts as blocked. Each request carries a random
 *   token, and the firewall answers with a hash of it: one for blocked,
 *   another for let through. So a 403 from another plugin, the server or a
 *   CDN is not mistaken for ours, and a page the firewall never saw is not
 *   mistaken for a pass.
 * - Many hosts don't let a site request its own pages. The owner can then
 *   turn blocking on anyway.
 * - After activation the check runs on the next admin page or cron run,
 *   because the plugin isn't loaded for other requests until then.
 * - The requests can take a while. Each run has an id, and its result only
 *   counts if nobody changed the mode or started another run meanwhile. A
 *   run that is cut off is finished by cron.
 *
 * The requests go only to this site.
 */
final class SelfCheck implements Module {

	/**
	 * Option with the check's state. Network-wide when the plugin is.
	 * Keys: new (installed with the firewall on), state, run, tried, tries,
	 * anyway, idle, at, where, rule, error.
	 */
	const OPTION = 'swph_firewall_check';

	/**
	 * Cron hook for the check after activation.
	 */
	const HOOK = 'swph_firewall_check';

	/**
	 * Form action for the buttons.
	 */
	const ACTION = 'swph_firewall_switch';

	/**
	 * Seconds before a check that was started but never finished runs again.
	 */
	const RETRY = 120;

	/**
	 * How many times a check that is cut off is started before giving up.
	 */
	const TRIES = 3;

	/**
	 * Seconds to wait for each page.
	 */
	const TIMEOUT = 10;

	/**
	 * A page that fails faster than this many seconds is asked for once more.
	 */
	const QUICK = 5;

	/**
	 * Whether a failed "turn on" is putting the firewall back to watch-only
	 * right now. It was not blocking before, so nothing got weaker.
	 *
	 * @var bool
	 */
	private static $undoing = false;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_settings_initial', array( __CLASS__, 'initial' ) );
		add_action( 'swph_settings_reset', array( __CLASS__, 'after_reset' ) );
		add_action( self::HOOK, array( __CLASS__, 'run_pending' ) );
		add_action( 'admin_init', array( __CLASS__, 'admin_init' ), 5 );
		add_action( 'admin_notices', array( __CLASS__, 'notice' ) );
		add_action( 'network_admin_notices', array( __CLASS__, 'notice' ) );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle' ) );
	}

	/**
	 * First activation: store the firewall as on and ask for a check. The
	 * default stays off, so sites that update keep what they have.
	 *
	 * Runs in the activation hook, before WordPress lists the plugin as
	 * active and without our modules, so it writes the options itself.
	 *
	 * @param bool $network Whether the plugin is being activated for a network.
	 */
	public static function install( bool $network ): void {
		$settings = self::initial( array(), true );
		$state    = array(
			'new'   => 1,
			'state' => 'pending',
		);
		if ( $network ) {
			update_site_option( Settings::OPTION, $settings );
			update_site_option( self::OPTION, $state );
		} else {
			update_option( Settings::OPTION, $settings, true );
			update_option( self::OPTION, $state, false );
		}
		Settings::flush();
		self::schedule();
	}

	/**
	 * Settings a site starts with, and goes back to on a reset. Only sites
	 * installed with the firewall on get it back.
	 *
	 * @param mixed $settings Settings.
	 * @param bool  $install  Whether this is the first activation.
	 * @return array<string,mixed>
	 */
	public static function initial( $settings, bool $install = false ): array {
		$settings = is_array( $settings ) ? $settings : array();
		if ( $install || ! empty( self::state()['new'] ) ) {
			$settings['firewall_mode'] = 'on';
		}
		return $settings;
	}

	/**
	 * After a reset: check again if the firewall came back on, and forget an
	 * old result if not.
	 */
	public static function after_reset(): void {
		if ( 'on' === Firewall::mode() ) {
			self::put( array( 'state' => 'pending' ) );
			self::schedule();
		} else {
			self::put( array() );
		}
	}

	/**
	 * Run a waiting check soon, also when nobody opens wp-admin (WP-CLI installs).
	 *
	 * @param int $delay Seconds from now.
	 */
	private static function schedule( int $delay = 30 ): void {
		wp_clear_scheduled_hook( self::HOOK );
		wp_schedule_single_event( time() + $delay, self::HOOK );
	}

	/**
	 * Run a waiting check when someone who manages the plugin opens wp-admin,
	 * so the page they see already shows the result.
	 */
	public static function admin_init(): void {
		$state = (string) ( self::state()['state'] ?? '' );
		if ( ! in_array( $state, array( 'pending', 'blocked', 'failed' ), true ) || wp_doing_ajax() || ! current_user_can( Page::capability() ) ) {
			return;
		}
		if ( 'pending' !== $state ) {
			if ( 'on' !== Firewall::mode() ) {
				return;
			}
			// A failed check, yet blocking is on: another request that loaded
			// its settings earlier wrote the old mode back. Check again.
			self::put( array( 'state' => 'pending' ) );
		}
		self::run_pending();
	}

	/**
	 * Run the check that activation or a reset asked for.
	 */
	public static function run_pending(): void {
		$state = self::state();
		if ( 'pending' !== ( $state['state'] ?? '' ) || (int) ( $state['tried'] ?? 0 ) > time() - self::RETRY ) {
			return;
		}
		if ( ! Firewall::active() || 'on' !== Firewall::mode() ) {
			// Nothing blocks right now. If a wp-config.php constant paused the
			// firewall, the check still has to run once it is back.
			if ( 'on' !== Firewall::mode() ) {
				self::put( array() );
			}
			return;
		}
		$anyway = ! empty( $state['anyway'] );
		$idle   = ! empty( $state['idle'] );
		$tries  = (int) ( $state['tries'] ?? 0 );
		if ( $tries >= self::TRIES ) {
			// Something ends the request every time. Stop trying.
			self::finish(
				array(
					'state' => 'failed',
					'where' => 'home',
					'error' => __( 'the test was cut off each time', 'baltoro-secure-my-site' ),
				),
				$anyway,
				$idle
			);
			return;
		}
		self::run( $anyway, $idle, $tries );
	}

	/**
	 * Check the site and act on the result.
	 *
	 * @param bool $anyway Whether "couldn't check" is accepted.
	 * @param bool $idle   Whether the firewall wasn't blocking before this.
	 * @param int  $tries  Checks started before this one that never finished.
	 */
	private static function run( bool $anyway, bool $idle, int $tries = 0 ): void {
		$run = wp_generate_password( 12, false );
		self::put(
			array(
				'state'  => 'pending',
				'run'    => $run,
				'tried'  => time(),
				'tries'  => $tries + 1,
				'anyway' => $anyway ? 1 : 0,
				'idle'   => $idle ? 1 : 0,
			)
		);
		// If the host stops this request halfway, cron finishes the job.
		self::schedule( self::RETRY + 30 );
		$result = self::check();

		// Someone may have saved settings while the pages loaded: their
		// choice counts, and nothing of theirs may be written over.
		Settings::refresh();
		Settings::forget_cached( self::OPTION );
		if ( ( self::state()['run'] ?? '' ) !== $run ) {
			return;
		}
		if ( 'on' !== Firewall::mode() ) {
			self::clear();
			return;
		}
		self::finish( $result, $anyway, $idle );
	}

	/**
	 * Keep a result, and stop blocking unless it passed or was accepted.
	 *
	 * @param array<string,string> $result Result of check().
	 * @param bool                 $anyway Whether "couldn't check" is accepted.
	 * @param bool                 $idle   Whether the firewall wasn't blocking before.
	 */
	private static function finish( array $result, bool $anyway, bool $idle ): void {
		wp_clear_scheduled_hook( self::HOOK );
		if ( 'failed' === $result['state'] && $anyway ) {
			$result['state'] = 'accepted';
		}
		self::put( $result + array( 'at' => time() ) );
		if ( in_array( $result['state'], array( 'blocked', 'failed' ), true ) ) {
			self::$undoing = $idle;
			Settings::set( 'firewall_mode', 'log' );
			self::$undoing = false;
		}
	}

	/**
	 * Whether a failed "turn on" is being undone, which is no reason to alert
	 * anyone that a protection was switched off.
	 */
	public static function undoing(): bool {
		return self::$undoing;
	}

	/**
	 * Turn blocking on, check the site, and step back to watch-only if needed.
	 *
	 * @param bool $anyway Keep blocking on when the check can't run. A page the
	 *                     firewall blocks still switches it to watch-only.
	 * @return bool False if it ended up watching only; notice() says why.
	 */
	public static function turn_on( bool $anyway = false ): bool {
		$idle = 'on' !== Firewall::mode();
		Settings::set( 'firewall_mode', 'on' );
		if ( ! Firewall::active() ) {
			// Off in wp-config.php: check once that is lifted.
			self::put( array( 'state' => 'pending' ) );
			return true;
		}
		self::run( $anyway, $idle );
		return 'on' === Firewall::mode();
	}

	/**
	 * Forget the last result: the owner chose a mode that needs no check.
	 */
	public static function clear(): void {
		self::put( array() );
		wp_clear_scheduled_hook( self::HOOK );
	}

	/**
	 * Pages to ask for, by name.
	 *
	 * @return array<string,string>
	 */
	private static function urls(): array {
		return array(
			'home'  => home_url( '/' ),
			'login' => wp_login_url(),
			'rest'  => rest_url( 'wp/v2/types/post' ),
		);
	}

	/**
	 * Ask the site for its own pages as a visitor.
	 *
	 * @return array<string,string> state (passed, blocked or failed), and where, rule and error.
	 */
	public static function check(): array {
		if ( Playground::is() ) {
			// The demo runs in the visitor's browser: no server to ask, no visitors to block.
			return array( 'state' => 'passed' );
		}
		$why = self::unsupported();
		if ( '' !== $why ) {
			return array(
				'state' => 'failed',
				'where' => 'home',
				'error' => $why,
			);
		}
		// The early check must know the new mode now, not at the end of this request.
		Extended::sync();
		foreach ( self::urls() as $where => $url ) {
			$start  = microtime( true );
			$result = self::ask( $url, 'login' !== $where );
			if ( 'failed' === $result['state'] && microtime( true ) - $start < self::QUICK ) {
				// One blip on a busy server is no reason to stop blocking.
				$result = self::ask( $url, 'login' !== $where );
			}
			if ( 'passed' !== $result['state'] ) {
				return $result + array( 'where' => $where );
			}
		}
		return array( 'state' => 'passed' );
	}

	/**
	 * Why the firewall can't answer a check on this site, or ''. Extended
	 * protection copied from another site (a staging copy, say) loads that
	 * site's Early class before ours, maybe from an older version.
	 */
	private static function unsupported(): string {
		if ( ! method_exists( Early::class, 'mark_passed' ) || Extended::moved() ) {
			return __( 'extended protection on this site still runs the firewall of the site it was copied from', 'baltoro-secure-my-site' );
		}
		return '';
	}

	/**
	 * Ask for one page.
	 *
	 * @param string $url       Address.
	 * @param bool   $cacheable Whether a cache may answer for it.
	 * @return array<string,string> Result of judge().
	 */
	private static function ask( string $url, bool $cacheable ): array {
		$token    = wp_generate_password( 32, false );
		$response = wp_remote_get(
			add_query_arg( 'swph_check', wp_generate_password( 8, false ), $url ),
			array(
				'timeout'     => self::TIMEOUT,
				'redirection' => 0,
				'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- Core filter.
				'headers'     => array(
					Early::CHECK_HEADER => $token,
					'Cache-Control'     => 'no-cache',
				),
			)
		);
		return self::judge( $response, $token, $cacheable );
	}

	/**
	 * What one answer means.
	 *
	 * @param array|\WP_Error $response  Response.
	 * @param string          $token     The token sent.
	 * @param bool            $cacheable Whether an ordinary page without the firewall's mark is fine.
	 * @return array<string,string>
	 */
	public static function judge( $response, string $token, bool $cacheable = true ): array {
		if ( is_wp_error( $response ) ) {
			return array(
				'state' => 'failed',
				'error' => substr( sanitize_text_field( $response->get_error_message() ), 0, 200 ),
			);
		}
		$reply = explode( ' ', (string) wp_remote_retrieve_header( $response, Early::BLOCK_HEADER ), 2 );
		if ( hash_equals( Early::check_reply( $token ), $reply[0] ) ) {
			return array(
				'state' => 'blocked',
				'rule'  => sanitize_key( $reply[1] ?? '' ),
			);
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		// The firewall let it through, so whatever came after is not its doing.
		// An ordinary page without its mark came from a cache: visitors get
		// that too. The login page is never cached. Any other answer says
		// nothing about the firewall.
		$through = hash_equals( Early::check_reply( $token, false ), (string) wp_remote_retrieve_header( $response, Early::PASS_HEADER ) );
		if ( $code < 200 || $code >= 500 || ( ! $through && ( $code >= 300 || ! $cacheable ) ) ) {
			return array(
				'state' => 'failed',
				'error' => $code < 300 && $code >= 200 ? __( 'the answer did not come through the firewall', 'baltoro-secure-my-site' ) : 'HTTP ' . $code,
			);
		}
		return array( 'state' => 'passed' );
	}

	/**
	 * Why the firewall is only watching, in plain words.
	 *
	 * @param array<string,mixed> $state Result.
	 */
	public static function explain( array $state ): string {
		$pages = array(
			'home'  => __( 'home page', 'baltoro-secure-my-site' ),
			'login' => __( 'login page', 'baltoro-secure-my-site' ),
			'rest'  => __( 'REST API', 'baltoro-secure-my-site' ),
		);
		$page  = $pages[ $state['where'] ?? '' ] ?? $pages['home'];
		if ( 'blocked' === ( $state['state'] ?? '' ) ) {
			/* translators: 1: page, such as "home page", 2: firewall rule id. */
			return sprintf( __( 'The firewall is watching, not blocking. In a test it blocked your own %1$s (rule %2$s), so it was switched to watch-only to keep your site open to visitors. Turn that rule off on the Firewall page, then turn blocking on again.', 'baltoro-secure-my-site' ), $page, (string) ( $state['rule'] ?? '' ) );
		}
		/* translators: 1: page, such as "home page", 2: error message. */
		return sprintf( __( 'The firewall is watching, not blocking. Your site could not open its own %1$s to test that visitors still get through (%2$s). Some hosts don\'t allow this. Until you choose, attacks are listed but not blocked. You can test again, or block attacks anyway and check your site in a private window.', 'baltoro-secure-my-site' ), $page, (string) ( $state['error'] ?? '' ) );
	}

	/**
	 * Tell the owner when a check switched the firewall to watch-only. Stays
	 * until they pick one of the buttons or save the firewall's mode.
	 */
	public static function notice(): void {
		$state = self::state();
		if ( ! in_array( $state['state'] ?? '', array( 'blocked', 'failed' ), true ) || 'log' !== Firewall::mode() || ! Firewall::active() ) {
			return;
		}
		if ( ! current_user_can( Page::capability() ) || ! Page::notice_screen( array( 'dashboard', 'plugins' ) ) ) {
			return;
		}
		echo '<div class="notice notice-warning" data-testid="swph-firewall-check" data-state="' . esc_attr( (string) $state['state'] ) . '"><p>' . esc_html( self::explain( $state ) ) . '</p>';
		echo '<div style="display:flex;flex-wrap:wrap;gap:8px;margin:0 0 12px">';
		if ( 'blocked' === $state['state'] ) {
			echo '<a class="button" href="' . esc_url( Page::url( Page::FIREWALL ) . '#swph-fw-rules' ) . '">' . esc_html__( 'Open the firewall rules', 'baltoro-secure-my-site' ) . '</a>';
		}
		self::button( 'on', __( 'Test again and turn on', 'baltoro-secure-my-site' ), 'button-primary' );
		if ( 'failed' === $state['state'] ) {
			self::button( 'anyway', __( 'Block attacks anyway', 'baltoro-secure-my-site' ) );
		}
		self::button( 'watch', __( 'Keep watching only', 'baltoro-secure-my-site' ) );
		echo '</div></div>';
	}

	/**
	 * A one-button form that switches the firewall.
	 *
	 * @param string $to          "on", "anyway" (on, even if the check can't run) or "watch".
	 * @param string $label       Button text.
	 * @param string $class_names Extra button classes.
	 */
	public static function button( string $to, string $label, string $class_names = '' ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION ) . '" /><input type="hidden" name="to" value="' . esc_attr( $to ) . '" />';
		wp_nonce_field( self::ACTION );
		printf( '<button type="submit" class="button %1$s" data-testid="swph-firewall-switch-%2$s">%3$s</button></form>', esc_attr( $class_names ), esc_attr( $to ), esc_html( $label ) );
	}

	/**
	 * The buttons' form handler. Ends on the Firewall page.
	 */
	public static function handle(): void {
		Page::guard();
		check_admin_referer( self::ACTION );
		$to = isset( $_POST['to'] ) ? sanitize_key( wp_unslash( $_POST['to'] ) ) : '';
		if ( 'watch' === $to ) {
			Settings::set( 'firewall_mode', 'log' );
			self::clear();
			Page::flash( array( 'success' => __( 'The firewall is watching only. It lists attacks but doesn\'t block them.', 'baltoro-secure-my-site' ) ) );
		} elseif ( in_array( $to, array( 'on', 'anyway' ), true ) ) {
			// When it steps back to watch-only, notice() says why.
			if ( self::turn_on( 'anyway' === $to ) && Firewall::active() ) {
				Page::flash( array( 'success' => self::success() ) );
			}
		}
		wp_safe_redirect( Page::url( Page::FIREWALL ) );
		exit;
	}

	/**
	 * What to say after blocking was turned on.
	 */
	public static function success(): string {
		return 'passed' !== ( self::state()['state'] ?? '' )
			? __( 'The firewall is blocking attacks. The test of your site didn\'t finish, so open it in a private window to check that visitors still get through.', 'baltoro-secure-my-site' )
			: __( 'The firewall is blocking attacks. Your home page, login page and REST API passed the test.', 'baltoro-secure-my-site' );
	}

	/**
	 * Whether this site was installed with the firewall on.
	 */
	public static function started_on(): bool {
		return ! empty( self::state()['new'] );
	}

	/**
	 * Whether a check put the firewall on watch-only and nobody has chosen since.
	 */
	public static function stepped_back(): bool {
		return in_array( self::state()['state'] ?? '', array( 'blocked', 'failed' ), true );
	}

	/**
	 * Stored state.
	 *
	 * @return array<string,mixed>
	 */
	private static function state(): array {
		$state = Settings::is_network() ? get_site_option( self::OPTION, array() ) : get_option( self::OPTION, array() );
		return is_array( $state ) ? $state : array();
	}

	/**
	 * Replace the state, keeping the new-install mark.
	 *
	 * @param array<string,mixed> $state State.
	 */
	private static function put( array $state ): void {
		$old = self::state();
		if ( ! empty( $old['new'] ) ) {
			$state['new'] = 1;
		}
		if ( $state === $old ) {
			return;
		}
		if ( Settings::is_network() ) {
			update_site_option( self::OPTION, $state );
		} else {
			update_option( self::OPTION, $state, false );
		}
	}
}
