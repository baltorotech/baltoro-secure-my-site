<?php
/**
 * Optional custom login address. Off by default, and labelled as obscurity.
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Serves the normal login page at a new address and shows a "not found" page at
 * wp-login.php, which cuts down the noise from bots. It is not real protection,
 * because the address can leak, so it never adds to the security score; login
 * limits and two-factor stay the actual defence and work the same at the new
 * address. XML-RPC and the REST API are not affected.
 *
 * To get back in without the address, add SWPH_RECOVERY_MODE or
 * SWPH_DISABLE_LOGINURL to wp-config.php.
 */
final class LoginUrl implements Module {

	/**
	 * Addresses that can't be used, because WordPress or common plugins already use them.
	 */
	const RESERVED = array( 'admin', 'administrator', 'dashboard', 'login', 'wp-admin', 'wp-login', 'wp-login-php', 'wp-content', 'wp-includes', 'wp-json', 'wp-signup', 'wp-activate', 'wp-cron', 'xmlrpc', 'feed', 'comments', 'embed', 'sitemap', 'robots', 'search', 'page', 'author', 'category', 'tag', 'my-account', 'checkout', 'cart' );

	/**
	 * This request is for the new login address.
	 *
	 * @var bool
	 */
	private $serve = false;

	/**
	 * This request went straight to wp-login.php and should not find it.
	 *
	 * @var bool
	 */
	private $hide = false;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		if ( ! self::active() ) {
			return;
		}
		$this->detect();
		add_action( 'wp_loaded', array( $this, 'route' ), 1 );
		add_filter( 'site_url', array( $this, 'filter_url' ), 100, 1 );
		add_filter( 'network_site_url', array( $this, 'filter_url' ), 100, 1 );
		add_filter( 'wp_redirect', array( $this, 'filter_redirect' ), 100, 1 );
		// Core sends /login and /admin to the login page, which would give the new address away.
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
	}

	/**
	 * Setting defaults.
	 *
	 * @param array $defaults Defaults.
	 */
	public static function defaults( array $defaults ): array {
		return array_merge(
			$defaults,
			array(
				'module_loginurl' => true,
				'login_slug'      => '',
			)
		);
	}

	/**
	 * Whether the custom address is in use for this request.
	 */
	public static function active(): bool {
		return '' !== self::slug()
			&& Settings::module_enabled( 'loginurl' )
			&& ! Plugin::in_recovery_mode()
			&& ! is_multisite()
			&& ! ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * The stored address, or an empty string when off.
	 */
	public static function slug(): string {
		$slug = (string) Settings::get( 'login_slug', '' );
		return self::format_ok( $slug ) && ! self::reserved( $slug ) ? $slug : '';
	}

	/**
	 * Whether an address has the allowed shape.
	 *
	 * @param string $slug Address.
	 */
	private static function format_ok( string $slug ): bool {
		return (bool) preg_match( '/^[a-z0-9][a-z0-9-]{3,48}[a-z0-9]$/D', $slug );
	}

	/**
	 * Whether an address is taken by WordPress.
	 *
	 * @param string $slug Address.
	 */
	private static function reserved( string $slug ): bool {
		return in_array( $slug, self::RESERVED, true ) || 0 === strpos( $slug, 'wp-' );
	}

	/**
	 * Check a new address.
	 *
	 * @param string $slug Address.
	 * @return true|\WP_Error
	 */
	public static function valid_slug( string $slug ) {
		if ( ! self::format_ok( $slug ) ) {
			return new \WP_Error( 'swph_slug_format', __( 'Use 5 to 50 lower-case letters, numbers and dashes, starting and ending with a letter or number.', 'baltoro-secure-my-site' ) );
		}
		if ( self::reserved( $slug ) ) {
			return new \WP_Error( 'swph_slug_reserved', __( 'That address is used by WordPress. Choose another.', 'baltoro-secure-my-site' ) );
		}
		return true;
	}

	/**
	 * Check that no page or post already uses an address.
	 *
	 * @param string $slug Address.
	 */
	public static function slug_free( string $slug ): bool {
		$types = get_post_types( array( 'public' => true ) );
		return null === get_page_by_path( $slug, OBJECT, array_values( $types ) );
	}

	/**
	 * The new login address.
	 *
	 * @param string|null $base Address of the WordPress folder. Defaults to site_url().
	 */
	public static function url( ?string $base = null ): string {
		$base = untrailingslashit( null === $base ? self::raw_site_url() : $base );
		if ( '' === (string) get_option( 'permalink_structure' ) ) {
			return $base . '/?' . self::slug();
		}
		return $base . '/' . user_trailingslashit( self::slug() );
	}

	/**
	 * The site address without our own filter.
	 */
	private static function raw_site_url(): string {
		$url = get_option( 'siteurl' );
		return set_url_scheme( (string) $url, is_ssl() ? 'https' : null );
	}

	/**
	 * Path of the current request, without the query string or trailing slash.
	 */
	private static function request_path(): string {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
		$path = wp_parse_url( $uri, PHP_URL_PATH );
		return untrailingslashit( rawurldecode( is_string( $path ) ? $path : '/' ) );
	}

	/**
	 * Work out whether this request is for the new address or for wp-login.php.
	 */
	private function detect(): void {
		global $pagenow;
		$path = self::request_path();
		$base = wp_parse_url( self::raw_site_url(), PHP_URL_PATH );
		$base = untrailingslashit( is_string( $base ) ? $base : '' );
		$slug = self::slug();

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Routing only.
		$plain = '' === (string) get_option( 'permalink_structure' ) && isset( $_GET[ $slug ] ) && in_array( $path, array( $base, $base . '/index.php' ), true );
		if ( $path === $base . '/' . $slug || $plain ) {
			$this->serve = true;
			$pagenow     = 'wp-login.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Core reads it to treat this as the login page.
			return;
		}
		// $pagenow also catches /wp-login.php/anything, which PHP still runs as wp-login.php.
		$file = is_string( $pagenow ) ? $pagenow : '';
		if ( ( self::is_login_file( $path ) || self::is_login_file( '/' . $file ) ) && ! self::direct_allowed() ) {
			$this->hide = true;
		}
	}

	/**
	 * Whether a path points at wp-login.php or a sign-up address. On a single site
	 * wp-signup.php and wp-activate.php only redirect to the login page, which
	 * would give the new address away.
	 *
	 * @param string $path Request path.
	 */
	public static function is_login_file( string $path ): bool {
		return (bool) preg_match( '#/(wp-login\.php|wp-register\.php|wp-signup\.php|wp-activate\.php)$#i', $path );
	}

	/**
	 * Form posts that must still reach wp-login.php, such as the password form on a protected post.
	 */
	private static function direct_allowed(): bool {
		// wp-login.php reads the action from $_REQUEST, where a posted action wins
		// over the query string, so both must say postpass.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Routing only.
		$get = isset( $_GET['action'] ) && is_string( $_GET['action'] ) ? sanitize_key( wp_unslash( $_GET['action'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Routing only.
		$request = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
		return 'postpass' === $get && 'postpass' === $request;
	}

	/**
	 * Serve the login page at the new address, and hide the old one.
	 */
	public function route(): void {
		if ( $this->serve ) {
			$this->serve_login();
			return;
		}
		if ( is_user_logged_in() ) {
			return;
		}
		if ( $this->hide ) {
			$this->not_found();
			return;
		}
		global $pagenow;
		// Logged-out visits to wp-admin would be sent to the login page, revealing the address.
		if ( is_admin() && ! wp_doing_ajax() && ! wp_doing_cron() && 'admin-post.php' !== $pagenow ) {
			wp_safe_redirect( home_url( '/' ) );
			exit;
		}
	}

	/**
	 * Load wp-login.php as it would load on its own.
	 */
	private function serve_login(): void {
		// wp-login.php keeps these in the global scope and reads them back with `global`.
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
		global $error, $interim_login, $action, $user_login, $user, $redirect_to, $errors;
		require_once ABSPATH . 'wp-login.php';
		exit;
	}

	/**
	 * Show the theme's "not found" page.
	 */
	private function not_found(): void {
		global $pagenow, $wp_query;
		$pagenow = 'index.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Hand the request back to the theme.
		status_header( 404 );
		nocache_headers();
		if ( ! defined( 'WP_USE_THEMES' ) ) {
			define( 'WP_USE_THEMES', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- Core constant.
		}
		wp( array( 'error' => '404' ) );
		if ( $wp_query instanceof \WP_Query ) {
			$wp_query->set_404();
		}
		status_header( 404 );
		require_once ABSPATH . WPINC . '/template-loader.php';
		exit;
	}

	/**
	 * Point wp-login.php links at the new address.
	 *
	 * @param string $url Address.
	 */
	public function filter_url( $url ): string {
		return self::rewrite( (string) $url );
	}

	/**
	 * Rewrite one wp-login.php address.
	 *
	 * @param string $url Address.
	 */
	public static function rewrite( string $url ): string {
		$parts = explode( '?', $url, 2 );
		if ( ! preg_match( '#(^|/)wp-login\.php$#', $parts[0] ) ) {
			return $url;
		}
		// The password form on protected posts is public, so it keeps posting to
		// wp-login.php, which still accepts it, instead of showing the new address.
		if ( isset( $parts[1] ) && preg_match( '/(^|&)action=postpass(&|#|$)/', $parts[1] ) ) {
			return $url;
		}
		$base = preg_replace( '#/?wp-login\.php$#', '', $parts[0] );
		$new  = self::url( '' === $base ? self::raw_site_url() : $base );
		if ( isset( $parts[1] ) && '' !== $parts[1] ) {
			$new .= ( false === strpos( $new, '?' ) ? '?' : '&' ) . $parts[1];
		}
		return $new;
	}

	/**
	 * Rewrite redirects to wp-login.php, including the relative ones core uses.
	 *
	 * @param string $location Redirect target.
	 */
	public function filter_redirect( $location ): string {
		$location = (string) $location;
		if ( 0 === strpos( $location, 'wp-login.php' ) ) {
			return self::rewrite( untrailingslashit( self::raw_site_url() ) . '/' . $location );
		}
		return self::rewrite( $location );
	}
}
