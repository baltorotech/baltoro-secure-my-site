<?php
/**
 * Security headers: HSTS, nosniff, Referrer-Policy, clickjacking protection,
 * and no X-Powered-By.
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Headers are sent by PHP on pages WordPress serves: the site, the admin area,
 * the login page and the REST API. Each one is its own switch, so a site that
 * breaks with one can keep the rest.
 */
final class Headers implements Module {

	/**
	 * HSTS lifetime: one year. Preload needs two years and a confirm step, so it waits.
	 */
	const HSTS_AGE = 31536000;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		if ( ! Settings::module_enabled( 'hardening' ) || Plugin::in_recovery_mode() ) {
			return;
		}
		add_action( 'send_headers', array( $this, 'send' ) );
		add_action( 'admin_init', array( $this, 'send' ) );
		add_action( 'login_init', array( $this, 'send' ) );
		add_filter( 'rest_post_dispatch', array( $this, 'rest' ) );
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
				'header_nosniff'         => false,
				'header_referrer'        => false,
				'header_frames'          => false,
				'header_powered_by'      => false,
				'header_hsts'            => false,
				'header_hsts_subdomains' => false,
			)
		);
	}

	/**
	 * The headers to send for the current settings.
	 *
	 * @param array $settings Settings.
	 * @param bool  $https    Whether this request uses HTTPS.
	 * @return array<string,string>
	 */
	public static function build( array $settings, bool $https ): array {
		$headers = array();
		if ( ! empty( $settings['header_nosniff'] ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}
		if ( ! empty( $settings['header_referrer'] ) ) {
			$headers['Referrer-Policy'] = 'strict-origin-when-cross-origin';
		}
		if ( ! empty( $settings['header_frames'] ) ) {
			$headers['X-Frame-Options']         = 'SAMEORIGIN';
			$headers['Content-Security-Policy'] = "frame-ancestors 'self'";
		}
		if ( ! empty( $settings['header_powered_by'] ) ) {
			// Turns off old browser filters that can themselves be abused.
			$headers['X-XSS-Protection'] = '0';
		}
		// Browsers ignore HSTS over plain HTTP, and sending it there would be a mistake anyway.
		if ( $https && ! empty( $settings['header_hsts'] ) ) {
			$headers['Strict-Transport-Security'] = 'max-age=' . self::HSTS_AGE . ( empty( $settings['header_hsts_subdomains'] ) ? '' : '; includeSubDomains' );
		}
		return $headers;
	}

	/**
	 * Send the headers, unless output has started.
	 */
	public function send(): void {
		if ( headers_sent() ) {
			return;
		}
		$settings = Settings::all();
		foreach ( self::build( $settings, is_ssl() ) as $name => $value ) {
			// Another plugin or the server may already send a Content-Security-Policy; don't replace it.
			header( $name . ': ' . $value, 'Content-Security-Policy' !== $name );
		}
		if ( ! empty( $settings['header_powered_by'] ) ) {
			header_remove( 'X-Powered-By' );
		}
	}

	/**
	 * Add the headers to REST responses.
	 *
	 * @param \WP_HTTP_Response $response Response.
	 * @return \WP_HTTP_Response
	 */
	public function rest( $response ) {
		if ( $response instanceof \WP_HTTP_Response ) {
			$headers = self::build( Settings::all(), is_ssl() );
			unset( $headers['Content-Security-Policy'] );
			foreach ( $headers as $name => $value ) {
				$response->header( $name, $value );
			}
		}
		if ( ! headers_sent() && Settings::get( 'header_powered_by', false ) ) {
			header_remove( 'X-Powered-By' );
		}
		return $response;
	}

	/**
	 * Whether HSTS can be offered: the whole site already runs on HTTPS.
	 */
	public static function hsts_ready(): bool {
		return Config::https_ready();
	}
}
