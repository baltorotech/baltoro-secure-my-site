<?php
/**
 * Sends security alerts to the browsers admins turned on.
 *
 * @package SWPH
 */

namespace SWPH\Push;

use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Builds the short alert for a security event and posts it, encrypted, to
 * each stored subscription. Requests go only to the browser makers' push
 * services, never to BaltoroTech.
 */
final class Sender {

	/**
	 * Events that are pushed. Urgent ones go out with Urgency: high.
	 */
	const EVENTS = array(
		'malware_found'      => true,
		'admin_created'      => true,
		'protection_off'     => true,
		'plugin_deactivated' => true,
		'attack_spike'       => false,
		'vulnerable_found'   => true,
	);

	/**
	 * Site transient prefix for the once-an-hour limit per event type.
	 */
	const THROTTLE = 'swph_push_sent_';

	/**
	 * Hand a security event to the browsers, at most once an hour per type.
	 *
	 * @param string              $type   Event type.
	 * @param array<string,mixed> $fields Event fields.
	 */
	public static function on_event( $type, $fields = array() ): void {
		$type = (string) $type;
		// Flaws that are not serious are on the Vulnerabilities screen and in the daily email.
		if ( 'vulnerable_found' === $type && empty( $fields['serious'] ) ) {
			return;
		}
		if ( ! isset( self::EVENTS[ $type ] ) || get_site_transient( self::THROTTLE . $type ) ) {
			return;
		}
		$targets = Subscriptions::targets();
		if ( array() === $targets ) {
			return;
		}
		set_site_transient( self::THROTTLE . $type, 1, HOUR_IN_SECONDS );
		$message = self::message( $type, is_array( $fields ) ? $fields : array() );
		foreach ( $targets as $target ) {
			self::send( $target['user'], $target['sub'], $message, self::EVENTS[ $type ] );
		}
	}

	/**
	 * Send the test alert to one user's browsers.
	 *
	 * @param int $user_id User ID.
	 * @return int How many browsers accepted it.
	 */
	public static function test( int $user_id ): int {
		$message = array(
			't' => __( 'Test alert', 'baltoro-secure-my-site' ),
			'b' => __( 'Browser alerts from your site work. You will see urgent security alerts like this one.', 'baltoro-secure-my-site' ),
			'c' => self::code( 'n' ),
		);
		$sent    = 0;
		foreach ( Subscriptions::for_user( $user_id ) as $sub ) {
			if ( self::send( $user_id, $sub, $message, false ) ) {
				++$sent;
			}
		}
		return $sent;
	}

	/**
	 * Title, body and page code for an event. No names or addresses: the
	 * text passes through the browser maker's service.
	 *
	 * @param string              $type   Event type.
	 * @param array<string,mixed> $fields Event fields.
	 * @return array{t:string,b:string,c:string}
	 */
	public static function message( string $type, array $fields ): array {
		$site = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$site = '' === $site ? __( 'Your site', 'baltoro-secure-my-site' ) : mb_substr( $site, 0, 60 );
		switch ( $type ) {
			case 'malware_found':
				$count = max( 1, (int) ( $fields['count'] ?? 1 ) );
				/* translators: %d: number of files. */
				$body = sprintf( _n( 'The malware scan found %d suspicious file. Open the scan results to review it.', 'The malware scan found %d suspicious files. Open the scan results to review them.', $count, 'baltoro-secure-my-site' ), $count );
				return self::text( __( 'Possible malware found', 'baltoro-secure-my-site' ), $site, $body, 'm' );
			case 'admin_created':
				$role = sanitize_key( (string) ( $fields['role'] ?? '' ) );
				/* translators: %s: role name such as administrator. */
				$body = sprintf( __( 'An account was given %s powers. It is held until you approve it. If you did not expect this, deny it.', 'baltoro-secure-my-site' ), '' === $role ? __( 'extra', 'baltoro-secure-my-site' ) : $role );
				return self::text( __( 'New admin waiting for approval', 'baltoro-secure-my-site' ), $site, $body, 'a' );
			case 'protection_off':
				$body = __( 'A security protection was switched off. If you did not do this, check your security settings now.', 'baltoro-secure-my-site' );
				return self::text( __( 'A protection was switched off', 'baltoro-secure-my-site' ), $site, $body, 'h' );
			case 'plugin_deactivated':
				$body = __( 'Baltoro Secure My Site was deactivated. If you did not do this, someone may have access to your dashboard.', 'baltoro-secure-my-site' );
				return self::text( __( 'Security plugin switched off', 'baltoro-secure-my-site' ), $site, $body, 'p' );
			case 'vulnerable_found':
				$count = max( 1, (int) ( $fields['serious'] ?? 1 ) );
				/* translators: %d: number of plugins and themes. */
				$body = sprintf( _n( '%d installed plugin or theme may have a serious security flaw. See what to update.', '%d installed plugins or themes may have serious security flaws. See what to update.', $count, 'baltoro-secure-my-site' ), $count );
				return self::text( __( 'Known security flaw', 'baltoro-secure-my-site' ), $site, $body, 'v' );
			default:
				$blocked = (int) ( $fields['blocked'] ?? 0 );
				$minutes = (int) ( $fields['minutes'] ?? 10 );
				/* translators: 1: number of requests, 2: number of minutes. */
				$body = sprintf( __( 'The firewall blocked %1$d requests in %2$d minutes. It is handling them; check the firewall page for details.', 'baltoro-secure-my-site' ), $blocked, $minutes );
				return self::text( __( 'Attack in progress', 'baltoro-secure-my-site' ), $site, $body, 'f' );
		}
	}

	/**
	 * Encrypt and post one alert. Removes the subscription when the service says it is gone.
	 *
	 * @param int                  $user_id Owner of the subscription.
	 * @param array<string,mixed>  $sub     Subscription.
	 * @param array<string,string> $message Payload fields.
	 * @param bool                 $urgent  Whether to ask for high urgency.
	 * @return bool Whether the push service accepted it.
	 */
	public static function send( int $user_id, array $sub, array $message, bool $urgent ): bool {
		$endpoint = (string) $sub['endpoint'];
		$point    = Crypto::b64url_decode( (string) $sub['p256dh'] );
		$auth     = Crypto::b64url_decode( (string) $sub['auth'] );
		if ( ! Subscriptions::valid_endpoint( $endpoint ) || null === $point || null === $auth ) {
			return false;
		}
		$body          = Crypto::encrypt( (string) wp_json_encode( $message ), $point, $auth );
		$authorization = Vapid::authorization( $endpoint, time() );
		if ( null === $body || '' === $authorization ) {
			return false;
		}
		$response = wp_safe_remote_post(
			$endpoint,
			array(
				'timeout'     => 5,
				'redirection' => 0,
				'user-agent'  => 'BaltoroSecureMySite/' . SWPH_VERSION,
				'headers'     => array(
					'TTL'              => '86400',
					'Urgency'          => $urgent ? 'high' : 'normal',
					'Content-Type'     => 'application/octet-stream',
					'Content-Encoding' => 'aes128gcm',
					'Authorization'    => $authorization,
				),
				'body'        => $body,
			)
		);
		$status   = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
		if ( 404 === $status || 410 === $status ) {
			Subscriptions::remove( $user_id, Subscriptions::id( $endpoint ) );
		}
		return $status >= 200 && $status < 300;
	}

	/**
	 * Page code for the service worker's fixed list. Network installs keep
	 * the plugin's pages in the network admin, which has its own codes.
	 *
	 * @param string $code Single-site code.
	 */
	public static function code( string $code ): string {
		return Settings::is_network() ? strtoupper( $code ) : $code;
	}

	/**
	 * Payload with the site name in the title.
	 *
	 * @param string $title Title.
	 * @param string $site  Site name.
	 * @param string $body  Body.
	 * @param string $code  Page code.
	 * @return array{t:string,b:string,c:string}
	 */
	private static function text( string $title, string $site, string $body, string $code ): array {
		return array(
			't' => $site . ': ' . $title,
			'b' => $body,
			'c' => self::code( $code ),
		);
	}
}
