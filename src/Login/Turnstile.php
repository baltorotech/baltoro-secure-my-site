<?php
/**
 * Asks Cloudflare whether a Turnstile answer is good.
 *
 * @package SWPH
 */

namespace SWPH\Login;

defined( 'ABSPATH' ) || exit;

/**
 * One request to Cloudflare's siteverify per answer. It carries the site's
 * secret key and the answer from the visitor's browser, and nothing about the
 * visitor, the account or the form.
 */
final class Turnstile {

	const VERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- A documented service the owner turns on, as guideline 8 allows. See External services in readme.txt.
	const SCRIPT = 'https://challenges.cloudflare.com/turnstile/v0/api.js'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- The same service. Cloudflare requires its script to come from this address.

	/**
	 * The form field Cloudflare's script adds.
	 */
	const FIELD = 'cf-turnstile-response';

	/**
	 * Results of check().
	 */
	const OK      = 'ok';
	const MISSING = 'missing';
	const BAD     = 'bad';
	const HOST    = 'host';
	const SECRET  = 'secret';
	const DOWN    = 'down';
	const ODD     = 'odd';

	/**
	 * Longest answer Cloudflare gives.
	 */
	const MAX_TOKEN = 2048;

	/**
	 * Check an answer.
	 *
	 * @param string   $token  Answer from the browser.
	 * @param string   $secret Secret key.
	 * @param string   $action Which form it must be for.
	 * @param string[] $hosts  Host names it may be from.
	 * @return string One of the constants above. DOWN only when Cloudflare can't be
	 *                reached or fails: nothing a visitor puts in the answer leads to it.
	 */
	public static function check( string $token, string $secret, string $action, array $hosts ): string {
		if ( '' === $token ) {
			return self::MISSING;
		}
		if ( strlen( $token ) > self::MAX_TOKEN || ! preg_match( '/^[A-Za-z0-9._-]+$/D', $token ) ) {
			return self::BAD;
		}
		$response = wp_remote_post(
			self::VERIFY,
			array(
				'timeout'             => 5,
				'redirection'         => 0,
				'limit_response_size' => 16384,
				// WordPress's own user agent carries the site address.
				'user-agent'          => 'BaltoroSecureMySite/' . SWPH_VERSION,
				'body'                => array(
					'secret'   => $secret,
					'response' => $token,
				),
			)
		);
		if ( is_wp_error( $response ) || (int) wp_remote_retrieve_response_code( $response ) >= 500 ) {
			return self::DOWN;
		}
		return self::read( json_decode( (string) wp_remote_retrieve_body( $response ), true ), $action, $hosts );
	}

	/**
	 * Read Cloudflare's reply.
	 *
	 * @param mixed    $reply  Decoded reply.
	 * @param string   $action Which form the answer must be for.
	 * @param string[] $hosts  Host names it may be from.
	 */
	private static function read( $reply, string $action, array $hosts ): string {
		if ( ! is_array( $reply ) || ! isset( $reply['success'] ) ) {
			return self::ODD;
		}
		if ( true !== $reply['success'] ) {
			$codes = isset( $reply['error-codes'] ) && is_array( $reply['error-codes'] ) ? $reply['error-codes'] : array();
			return array_intersect( array( 'invalid-input-secret', 'missing-input-secret' ), $codes ) ? self::SECRET : self::BAD;
		}
		$host = isset( $reply['hostname'] ) && is_string( $reply['hostname'] ) ? self::bare_host( $reply['hostname'] ) : '';
		if ( '' === $host || ! in_array( $host, array_map( array( __CLASS__, 'bare_host' ), $hosts ), true ) ) {
			return self::HOST;
		}
		return ( $reply['action'] ?? null ) === $action ? self::OK : self::BAD;
	}

	/**
	 * A host name in lower case without "www.", because a site answers on both.
	 *
	 * @param string $host Host name.
	 */
	private static function bare_host( string $host ): string {
		return (string) preg_replace( '/^www\./', '', strtolower( $host ) );
	}
}
