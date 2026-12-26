<?php
/**
 * Closes the doors attackers use to find usernames and brute-force logins:
 * XML-RPC, the REST user list, author scans and pingbacks.
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Every switch here only filters WordPress at run time. Nothing is written to
 * files, so switching one off undoes it at once.
 */
final class Exposure implements Module {

	/**
	 * Routes payment services call to say an order was paid. They have no login,
	 * so each gateway checks the caller itself. Exact routes, never whole
	 * namespaces: the rest of wc/v3 stays closed.
	 */
	const PAYMENT_CALLBACKS = array(
		'/paypal/v1/incoming',     // WooCommerce PayPal Payments.
		'/wc/v3/paypal-webhooks',  // PayPal Standard in WooCommerce.
		'/wc/v3/payments/webhook', // WooPayments.
	);

	/**
	 * XML-RPC methods that let one request try many passwords or attack other sites.
	 */
	const RISKY_XMLRPC = array( 'system.multicall', 'system.listMethods', 'pingback.ping', 'pingback.extensions.getPingbacks' );

	/**
	 * REST routes that list or show user accounts. WordPress matches routes in any
	 * letter case, so this does too.
	 */
	const USER_ROUTE = '#^/wp/v2/users(?:/|$)#i';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		if ( ! Settings::module_enabled( 'hardening' ) || Plugin::in_recovery_mode() ) {
			return;
		}

		$xmlrpc = self::xmlrpc_mode();
		if ( 'off' === $xmlrpc ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array', PHP_INT_MAX );
			add_action( 'init', array( $this, 'refuse_xmlrpc' ), 0 );
			add_filter( 'wp_headers', array( $this, 'drop_pingback_header' ) );
			remove_action( 'wp_head', 'rsd_link' );
		} elseif ( 'limited' === $xmlrpc ) {
			add_filter( 'xmlrpc_methods', array( $this, 'limit_xmlrpc' ), PHP_INT_MAX );
			add_filter( 'wp_xmlrpc_server_class', array( $this, 'server_class' ), PHP_INT_MAX );
		}

		if ( Settings::get( 'hide_rest_users', false ) || Settings::get( 'rest_login_only', false ) ) {
			add_filter( 'rest_pre_dispatch', array( $this, 'guard_rest' ), 10, 3 );
		}

		if ( Settings::get( 'block_author_scans', false ) ) {
			add_action( 'parse_request', array( $this, 'block_author_query' ), 0 );
			add_filter( 'wp_sitemaps_add_provider', array( $this, 'drop_user_sitemap' ), 10, 2 );
			add_filter( 'oembed_response_data', array( $this, 'strip_oembed_author' ), 10, 1 );
		}

		if ( Settings::get( 'disable_pingbacks', false ) ) {
			add_filter( 'xmlrpc_methods', array( $this, 'drop_pingback_methods' ), PHP_INT_MAX );
			add_filter( 'wp_headers', array( $this, 'drop_pingback_header' ) );
			add_filter( 'pings_open', '__return_false', PHP_INT_MAX );
			add_filter( 'pre_option_default_ping_status', array( $this, 'closed' ) );
			add_filter( 'pre_option_default_pingback_flag', '__return_zero' );
			add_action( 'pre_ping', array( $this, 'no_self_pings' ) );
		}
	}

	/**
	 * Setting defaults. Everything starts off, so an update never changes a site
	 * by itself. The dashboard and the setup screen offer each one.
	 *
	 * @param array $defaults Defaults.
	 */
	public static function defaults( array $defaults ): array {
		return array_merge(
			$defaults,
			array(
				'module_hardening'   => true,
				'xmlrpc_mode'        => 'on',
				'hide_rest_users'    => false,
				'rest_login_only'    => false,
				'block_author_scans' => false,
				'disable_pingbacks'  => false,
			)
		);
	}

	/**
	 * XML-RPC setting: on (WordPress default), limited, or off.
	 */
	public static function xmlrpc_mode(): string {
		$mode = (string) Settings::get( 'xmlrpc_mode', 'on' );
		return in_array( $mode, array( 'on', 'limited', 'off' ), true ) ? $mode : 'on';
	}

	/**
	 * Refuse every XML-RPC request when XML-RPC is off, before any method runs.
	 */
	public function refuse_xmlrpc(): void {
		if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
			return;
		}
		status_header( 403 );
		header( 'Content-Type: text/plain; charset=utf-8' );
		echo esc_html__( 'XML-RPC is turned off on this site.', 'baltoro-secure-my-site' );
		exit;
	}

	/**
	 * Use the server class without system.multicall and system.listMethods.
	 *
	 * @param string $class_name Server class.
	 */
	public function server_class( $class_name ): string {
		return 'wp_xmlrpc_server' === $class_name && class_exists( 'wp_xmlrpc_server', false ) ? XmlrpcServer::class : (string) $class_name;
	}

	/**
	 * Drop the XML-RPC methods attackers rely on, keeping the rest for apps like Jetpack.
	 *
	 * @param array $methods Method name to callback.
	 */
	public function limit_xmlrpc( $methods ): array {
		return array_diff_key( (array) $methods, array_flip( self::RISKY_XMLRPC ) );
	}

	/**
	 * Drop pingback methods.
	 *
	 * @param array $methods Method name to callback.
	 */
	public function drop_pingback_methods( $methods ): array {
		return array_diff_key( (array) $methods, array_flip( array( 'pingback.ping', 'pingback.extensions.getPingbacks' ) ) );
	}

	/**
	 * Hide the user list from visitors who are not logged in, or close the whole
	 * REST API to them.
	 *
	 * @param mixed            $result  Response so far.
	 * @param \WP_REST_Server  $server  Server.
	 * @param \WP_REST_Request $request Request.
	 * @return mixed
	 */
	public function guard_rest( $result, $server, $request ) {
		unset( $server );
		if ( null !== $result || is_user_logged_in() || ! $request instanceof \WP_REST_Request ) {
			return $result;
		}
		$route = (string) $request->get_route();
		if ( self::rest_blocked( $route, (bool) Settings::get( 'hide_rest_users', false ), (bool) Settings::get( 'rest_login_only', false ) ) ) {
			return new \WP_Error( 'rest_forbidden', __( 'Sorry, you are not allowed to do that.', 'baltoro-secure-my-site' ), array( 'status' => 401 ) );
		}
		return $result;
	}

	/**
	 * Whether a REST route is closed to visitors who are not logged in.
	 *
	 * With "login only", the index, oEmbed, payment callbacks and any namespace
	 * listed with the swph_rest_public_namespaces filter stay open, because
	 * themes, contact forms and shops rely on them.
	 *
	 * @param string $route      Route, such as /wp/v2/users.
	 * @param bool   $hide_users Whether the user routes are hidden.
	 * @param bool   $login_only Whether the whole API needs a login.
	 */
	public static function rest_blocked( string $route, bool $hide_users, bool $login_only ): bool {
		$route = '/' . ltrim( $route, '/' );
		if ( $hide_users && preg_match( self::USER_ROUTE, $route ) ) {
			return true;
		}
		if ( ! $login_only || '/' === $route || in_array( untrailingslashit( $route ), self::PAYMENT_CALLBACKS, true ) ) {
			return false;
		}
		/**
		 * Filters REST namespaces that stay open to visitors when the REST API needs a login.
		 *
		 * @param string[] $namespaces Namespaces, such as 'oembed/1.0'.
		 */
		$open = (array) apply_filters( 'swph_rest_public_namespaces', array( 'oembed/1.0', 'contact-form-7/v1', 'wc/store', 'wc/store/v1', 'jetpack/v4' ) );
		foreach ( $open as $namespace ) {
			$namespace = '/' . trim( (string) $namespace, '/' );
			if ( '/' !== $namespace && ( $route === $namespace || 0 === strpos( $route, $namespace . '/' ) ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Stop ?author=1 scans, which turn user IDs into usernames, for visitors.
	 *
	 * @param \WP $wp Request.
	 */
	public function block_author_query( $wp ): void {
		if ( is_admin() || is_user_logged_in() || ! $wp instanceof \WP ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only check of a public query string.
		$author = isset( $_GET['author'] ) ? sanitize_text_field( wp_unslash( $_GET['author'] ) ) : null;
		if ( self::is_author_scan( $author, $wp->query_vars ) ) {
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	/**
	 * Whether a request is an author ID scan.
	 *
	 * @param string|null $author     The ?author= value, if any.
	 * @param array       $query_vars Parsed query vars.
	 */
	public static function is_author_scan( ?string $author, array $query_vars ): bool {
		if ( null !== $author && '' !== $author && preg_match( '/^-?[0-9]+(,-?[0-9]+)*$/', $author ) ) {
			return true;
		}
		return isset( $query_vars['author'] ) && is_numeric( $query_vars['author'] ) && empty( $query_vars['author_name'] );
	}

	/**
	 * Leave the user list out of the built-in sitemap.
	 *
	 * @param mixed  $provider Provider.
	 * @param string $name     Provider name.
	 * @return mixed
	 */
	public function drop_user_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Leave the author's name and link out of oEmbed responses.
	 *
	 * @param array $data Response data.
	 */
	public function strip_oembed_author( $data ): array {
		$data = (array) $data;
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}

	/**
	 * Remove the X-Pingback header.
	 *
	 * @param array $headers Headers.
	 */
	public function drop_pingback_header( $headers ): array {
		$headers = (array) $headers;
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/**
	 * Value for the default ping status option.
	 */
	public function closed(): string {
		return 'closed';
	}

	/**
	 * Don't send pingbacks either, starting with ones to this site's own posts.
	 *
	 * @param array $links Links WordPress is about to ping, passed by reference.
	 */
	public function no_self_pings( &$links ): void {
		$links = array();
	}
}
