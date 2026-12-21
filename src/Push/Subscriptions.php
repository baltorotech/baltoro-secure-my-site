<?php
/**
 * Browser push subscriptions, stored per user.
 *
 * @package SWPH
 */

namespace SWPH\Push;

use SWPH\Admin\Page;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Checks and keeps the browsers each admin turned alerts on for. Only
 * endpoints at the big browser makers' push services are accepted, so the
 * site can never be made to send requests anywhere else.
 */
final class Subscriptions {

	/**
	 * User meta key.
	 */
	const META = 'swph_push_subs';

	/**
	 * Most browsers per user.
	 */
	const MAX = 5;

	/**
	 * Push service hosts accepted as they are.
	 */
	const HOSTS = array(
		'fcm.googleapis.com',
		'updates.push.services.mozilla.com',
		'push.services.mozilla.com',
		'web.push.apple.com',
	);

	/**
	 * Push service domains accepted with any subdomain.
	 */
	const DOMAINS = array(
		'push.apple.com',
		'notify.windows.com',
	);

	/**
	 * Whether an endpoint is an https address at a known push service.
	 *
	 * @param string $endpoint Endpoint URL from the browser.
	 */
	public static function valid_endpoint( string $endpoint ): bool {
		if ( strlen( $endpoint ) > 1024 || preg_match( '/[\s\\\\]/', $endpoint ) ) {
			return false;
		}
		$parts = wp_parse_url( $endpoint );
		if ( ! is_array( $parts ) || 'https' !== strtolower( (string) ( $parts['scheme'] ?? '' ) ) || empty( $parts['host'] ) ) {
			return false;
		}
		if ( isset( $parts['port'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['fragment'] ) ) {
			return false;
		}
		// Rejects "@" anywhere before the path too, in case a parser disagrees about userinfo.
		if ( false !== strpos( (string) substr( $endpoint, 0, (int) strpos( $endpoint . '/', '/', 8 ) ), '@' ) ) {
			return false;
		}
		return self::known_host( strtolower( (string) $parts['host'] ) );
	}

	/**
	 * Whether a host is one of the push services.
	 *
	 * @param string $host Lowercase host name.
	 */
	public static function known_host( string $host ): bool {
		if ( in_array( $host, self::HOSTS, true ) ) {
			return true;
		}
		foreach ( self::DOMAINS as $domain ) {
			if ( $host === $domain || substr( $host, -strlen( $domain ) - 1 ) === '.' . $domain ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Check a subscription from the browser. Returns the clean record or an error code.
	 *
	 * @param string $endpoint Endpoint URL.
	 * @param string $p256dh   Browser public key, base64url.
	 * @param string $auth     Auth secret, base64url.
	 * @return array{endpoint:string,p256dh:string,auth:string}|string
	 */
	public static function check( string $endpoint, string $p256dh, string $auth ) {
		if ( ! self::valid_endpoint( $endpoint ) ) {
			return 'endpoint';
		}
		$point = Crypto::b64url_decode( $p256dh );
		if ( null === $point || ! Crypto::valid_point( $point ) ) {
			return 'p256dh';
		}
		$secret = Crypto::b64url_decode( $auth );
		if ( null === $secret || 16 !== strlen( $secret ) ) {
			return 'auth';
		}
		return array(
			'endpoint' => $endpoint,
			'p256dh'   => Crypto::b64url_encode( $point ),
			'auth'     => Crypto::b64url_encode( $secret ),
		);
	}

	/**
	 * Short id for a subscription, used by the Remove buttons.
	 *
	 * @param string $endpoint Endpoint URL.
	 */
	public static function id( string $endpoint ): string {
		return substr( hash( 'sha256', $endpoint ), 0, 16 );
	}

	/**
	 * A user's subscriptions.
	 *
	 * @param int $user_id User ID.
	 * @return array<int,array<string,mixed>>
	 */
	public static function for_user( int $user_id ): array {
		$subs = get_user_meta( $user_id, self::META, true );
		if ( ! is_array( $subs ) ) {
			return array();
		}
		return array_values(
			array_filter(
				$subs,
				static function ( $sub ) {
					return is_array( $sub ) && isset( $sub['endpoint'], $sub['p256dh'], $sub['auth'] );
				}
			)
		);
	}

	/**
	 * Add or refresh a checked subscription. The oldest goes when there are too many.
	 *
	 * @param int                 $user_id User ID.
	 * @param array<string,mixed> $sub     Record from check().
	 * @param int                 $now     Unix time.
	 */
	public static function add( int $user_id, array $sub, int $now ): void {
		$id   = self::id( (string) $sub['endpoint'] );
		$subs = array_values(
			array_filter(
				self::for_user( $user_id ),
				static function ( $old ) use ( $id ) {
					return self::id( (string) $old['endpoint'] ) !== $id;
				}
			)
		);

		$subs[] = array(
			'endpoint' => (string) $sub['endpoint'],
			'p256dh'   => (string) $sub['p256dh'],
			'auth'     => (string) $sub['auth'],
			'site'     => get_current_blog_id(),
			'added'    => $now,
		);
		update_user_meta( $user_id, self::META, array_slice( $subs, -self::MAX ) );
	}

	/**
	 * Remove one subscription by id.
	 *
	 * @param int    $user_id User ID.
	 * @param string $id      Id from id().
	 * @return bool Whether one was removed.
	 */
	public static function remove( int $user_id, string $id ): bool {
		$subs = self::for_user( $user_id );
		$kept = array_values(
			array_filter(
				$subs,
				static function ( $sub ) use ( $id ) {
					return ! hash_equals( self::id( (string) $sub['endpoint'] ), $id );
				}
			)
		);
		if ( count( $kept ) === count( $subs ) ) {
			return false;
		}
		if ( array() === $kept ) {
			delete_user_meta( $user_id, self::META );
		} else {
			update_user_meta( $user_id, self::META, $kept );
		}
		return true;
	}

	/**
	 * Every subscription that may get this site's alerts: the user still exists,
	 * may still manage the plugin, and (on a multisite without network
	 * activation) turned alerts on from this site.
	 *
	 * @return array<int,array{user:int,sub:array<string,mixed>}>
	 */
	public static function targets(): array {
		$network = Settings::is_network();
		$args    = array(
			'meta_key' => self::META, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Few rows, only when an alert is sent.
			'fields'   => 'ID',
			'number'   => 200,
		);
		if ( $network ) {
			$args['blog_id'] = 0;
		}
		$out  = array();
		$site = get_current_blog_id();
		foreach ( get_users( $args ) as $user_id ) {
			$user_id = (int) $user_id;
			if ( ! get_userdata( $user_id ) || ! user_can( $user_id, Page::capability() ) ) {
				continue;
			}
			foreach ( self::for_user( $user_id ) as $sub ) {
				if ( ! $network && is_multisite() && (int) ( $sub['site'] ?? 0 ) !== $site ) {
					continue;
				}
				$out[] = array(
					'user' => $user_id,
					'sub'  => $sub,
				);
			}
		}
		return $out;
	}

	/**
	 * Name of the browser maker, from the endpoint host, for the list of browsers.
	 *
	 * @param string $endpoint Endpoint URL.
	 */
	public static function label( string $endpoint ): string {
		$host = strtolower( (string) wp_parse_url( $endpoint, PHP_URL_HOST ) );
		if ( 'fcm.googleapis.com' === $host ) {
			return __( 'Chrome, Edge or another Chromium browser', 'baltoro-secure-my-site' );
		}
		if ( false !== strpos( $host, 'mozilla.com' ) ) {
			return __( 'Firefox', 'baltoro-secure-my-site' );
		}
		if ( false !== strpos( $host, 'apple.com' ) ) {
			return __( 'Safari', 'baltoro-secure-my-site' );
		}
		return __( 'Microsoft Edge (Windows)', 'baltoro-secure-my-site' );
	}
}
