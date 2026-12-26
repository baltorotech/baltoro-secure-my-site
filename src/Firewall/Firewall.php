<?php
/**
 * The firewall: checks each request before WordPress and other plugins act on it.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

use SWPH\Admin\Page;
use SWPH\Module;
use SWPH\Plugin;
use SWPH\Request;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * How a request is checked:
 *
 * 1. run() is called the moment WordPress loads this plugin's main file,
 *    before most other plugins and before WordPress reads the request.
 * 2. A request with no login cookie and no credentials that matches a
 *    blocking rule is stopped there, with a 403.
 * 3. A request with a login cookie that matches is checked again on
 *    plugins_loaded, once the cookie can be verified. A REST API request
 *    with other credentials (application passwords, Bearer tokens,
 *    WooCommerce keys) is checked again once WordPress has authenticated
 *    it (rest_authentication_errors), so core does the authenticating, with
 *    our login limits in place. Anything else is treated as a visitor.
 * 4. Administrators are never blocked. Rules marked "anon" (all built-in
 *    rules) apply to visitors and to accounts that can't write posts; other
 *    logged-in users skip them. A forged cookie only delays the block.
 *
 * Modes: off, log (record matches, block nothing) and on. Recovery: the
 * SWPH_DISABLE_FIREWALL constant, SWPH_RECOVERY_MODE, or switching a single
 * rule off on the Firewall page. SWPH_DISABLE_REMOTE_RULES turns off only
 * the rules that came from a feed.
 */
final class Firewall implements Module {

	const MODES = array( 'off', 'log', 'on' );

	/**
	 * Matches waiting for plugins_loaded, with the snapshot they came from.
	 *
	 * @var array<string,mixed>|null
	 */
	private static $deferred = null;

	/**
	 * Whether run() has checked this request.
	 *
	 * @var bool
	 */
	private static $ran = false;

	/**
	 * Register hooks (on plugins_loaded, after run()).
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		add_action( 'init', array( RuleSet::class, 'start_watching' ) );
	}

	/**
	 * Setting defaults. Off, so a site that updates never starts blocking by
	 * itself. New installs store "on" when they are activated (SelfCheck).
	 *
	 * @param array $defaults Defaults.
	 * @return array
	 */
	public static function defaults( array $defaults ): array {
		return array_merge(
			$defaults,
			array(
				'firewall_mode'      => 'off',
				'firewall_rules_off' => array(),
				'firewall_allow_ips' => array(),
			)
		);
	}

	/**
	 * The current mode.
	 */
	public static function mode(): string {
		$mode = Settings::get( 'firewall_mode', 'off' );
		return in_array( $mode, self::MODES, true ) ? $mode : 'off';
	}

	/**
	 * Whether the firewall is checking requests on this site at all.
	 */
	public static function active(): bool {
		return 'off' !== self::mode() && Settings::module_enabled( 'firewall' ) && ! Plugin::in_recovery_mode();
	}

	/**
	 * Check this request. Called from the main plugin file.
	 */
	public static function run(): void {
		if ( self::$ran || 'cli' === PHP_SAPI || ( defined( 'WP_INSTALLING' ) && WP_INSTALLING ) || ! self::active() ) {
			return;
		}
		// Extended protection already checked this visitor before WordPress
		// loaded, with the current rules. If its data file is out of date,
		// check again here and have it rewritten.
		if ( defined( 'SWPH_FIREWALL_EARLY_CHECKED' ) ) {
			if ( Extended::fresh( (string) SWPH_FIREWALL_EARLY_CHECKED ) ) {
				self::$ran = true;
				return;
			}
			Extended::stale();
		}
		self::$ran = true;

		// phpcs:disable WordPress.Security.NonceVerification -- The firewall reads every request; it changes nothing.
		$request = Snapshot::build( $_SERVER, $_GET, $_POST, $_COOKIE, null, $_FILES );
		// phpcs:enable
		$ip = Request::ip();
		// An older copy's Early class can be loaded already: see SelfCheck::unsupported().
		$marks = method_exists( Early::class, 'mark_passed' );
		if ( ! ( $marks && '' !== Early::check_token() ) && Request::ip_in( $ip, (array) Settings::get( 'firewall_allow_ips', array() ) ) ) {
			return;
		}

		// Checked as a visitor first. Matches on requests that carry a login
		// wait until WordPress knows who sent them.
		$result = Engine::check( $request, RuleSet::active(), true, time() );
		if ( $marks && null === $result['block'] ) {
			Early::mark_passed();
		}
		if ( null === $result['block'] && array() === $result['log'] ) {
			return;
		}
		if ( $request['auth'] ) {
			self::$deferred = array(
				'request' => $request,
				'ip'      => $ip,
			);
			add_action( 'plugins_loaded', array( __CLASS__, 'recheck' ), 0 );
			return;
		}
		self::finish( $result, $request, $ip );
	}

	/**
	 * Check a request with a login again, now that the cookie can be verified.
	 */
	public static function recheck(): void {
		if ( null === self::$deferred ) {
			return;
		}
		$user = (int) wp_validate_auth_cookie( '', 'logged_in' );
		if ( 0 === $user && self::$deferred['request']['creds'] && self::rest_request( self::$deferred['request'] ) ) {
			add_filter( 'rest_authentication_errors', array( __CLASS__, 'recheck_rest' ), PHP_INT_MAX );
			return;
		}
		self::decide( $user );
	}

	/**
	 * Check a REST API request with credentials once WordPress has
	 * authenticated it.
	 *
	 * @param mixed $errors Authentication result so far, passed on unchanged.
	 * @return mixed
	 */
	public static function recheck_rest( $errors ) {
		remove_filter( 'rest_authentication_errors', array( __CLASS__, 'recheck_rest' ), PHP_INT_MAX );
		if ( null !== self::$deferred ) {
			self::decide( is_wp_error( $errors ) ? 0 : get_current_user_id() );
		}
		return $errors;
	}

	/**
	 * Whether a request is for the REST API, judged by its address, since
	 * WordPress only knows later, when it parses the request.
	 *
	 * @param array<string,mixed> $request Snapshot.
	 */
	private static function rest_request( array $request ): bool {
		if ( isset( $request['query']['rest_route'] ) ) {
			return true;
		}
		$prefix = '/' . trim( rest_get_url_prefix(), '/' ) . '/';
		return false !== strpos( (string) $request['path'] . '/', $prefix );
	}

	/**
	 * Check a deferred request now that the user is known.
	 *
	 * @param int $user User ID, or 0 for a visitor.
	 */
	private static function decide( int $user ): void {
		$request        = self::$deferred['request'];
		$ip             = self::$deferred['ip'];
		self::$deferred = null;
		if ( $user > 0 && user_can( $user, Page::capability() ) ) {
			return;
		}
		self::finish( Engine::check( $request, RuleSet::active(), self::untrusted( $user ), time() ), $request, $ip );
	}

	/**
	 * Whether the built-in rules apply to a user: visitors, and accounts that
	 * can't write posts, which anyone can get on a shop or membership site.
	 *
	 * @param int $user User ID, or 0.
	 */
	public static function untrusted( int $user ): bool {
		return 0 === $user || ! user_can( $user, 'edit_posts' );
	}

	/**
	 * Record matches and block when needed.
	 *
	 * @param array<string,mixed> $result  Engine::check() result.
	 * @param array<string,mixed> $request Snapshot.
	 * @param string              $ip      Visitor IP.
	 */
	private static function finish( array $result, array $request, string $ip ): void {
		$now   = time();
		$block = 'on' === self::mode() ? $result['block'] : null;
		$hits  = $result['log'];
		if ( null !== $result['block'] && null === $block ) {
			$hits[] = $result['block'];
		}
		// One log write per request: the block if there is one, else the first match.
		if ( null === $block ) {
			if ( array() !== $hits ) {
				Log::add( $hits[0], $request, $ip, false, $now );
			}
			return;
		}
		Log::add( $block, $request, $ip, true, $now );

		/**
		 * Fires before the firewall stops a request.
		 *
		 * @param array<string,string> $block Rule id, target and parameter name.
		 * @param string               $ip    Visitor IP.
		 */
		do_action( 'swph_firewall_blocked', $block, $ip );
		self::deny( $block['rule'], $now );
	}

	/**
	 * Send the block page and stop. Plain English and no WordPress output
	 * functions, so it works this early.
	 *
	 * @param string $rule Rule id.
	 * @param int    $now  Unix time.
	 */
	public static function deny( string $rule, int $now ): void {
		Early::deny( $rule, $now );
	}
}
