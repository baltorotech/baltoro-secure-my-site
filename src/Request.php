<?php
/**
 * Request helpers.
 *
 * @package SWPH
 */

namespace SWPH;

defined( 'ABSPATH' ) || exit;

/**
 * Works out the visitor's IP address safely.
 */
final class Request {

	/**
	 * Headers a site owner may choose to trust when behind a proxy or CDN.
	 */
	const PROXY_HEADERS = array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_TRUE_CLIENT_IP' );

	/**
	 * The visitor's IP address.
	 *
	 * REMOTE_ADDR is used unless it belongs to a proxy the owner listed as trusted.
	 * Only then is the chosen forwarding header read, because any visitor can send
	 * those headers. X-Forwarded-For is read from the right, skipping trusted
	 * proxies, since proxies append to it and the left end is whatever the client sent.
	 */
	public static function ip(): string {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$remote = filter_var( $remote, FILTER_VALIDATE_IP ) ? $remote : '0.0.0.0';

		$header  = (string) Settings::get( 'ip_header', '' );
		$trusted = (array) Settings::get( 'trusted_proxies', array() );
		if ( ! in_array( $header, self::PROXY_HEADERS, true ) || empty( $_SERVER[ $header ] ) || ! self::ip_in( $remote, $trusted ) ) {
			return $remote;
		}
		$entries = array_reverse( array_map( 'trim', explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) ) ) );
		foreach ( $entries as $candidate ) {
			if ( ! filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
				return $remote;
			}
			if ( ! self::ip_in( $candidate, $trusted ) ) {
				return $candidate;
			}
		}
		return $remote;
	}

	/**
	 * Forwarding headers are present but no trusted proxy is set up, so every
	 * visitor may look like the proxy. The dashboard warns about this.
	 */
	public static function proxy_unconfigured(): bool {
		if ( array() !== (array) Settings::get( 'trusted_proxies', array() ) ) {
			return false;
		}
		foreach ( self::PROXY_HEADERS as $header ) {
			if ( ! empty( $_SERVER[ $header ] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The address used for rate limiting: IPv4 as is, IPv6 grouped by /64, since one
	 * customer usually gets a whole /64. IPv4-mapped IPv6 is treated as IPv4.
	 *
	 * @param string $ip IP address.
	 */
	public static function limit_key( string $ip ): string {
		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Invalid input returns false.
		if ( false === $packed ) {
			return $ip;
		}
		if ( 16 === strlen( $packed ) ) {
			if ( 0 === strpos( $packed, str_repeat( "\0", 10 ) . "\xff\xff" ) ) {
				return (string) inet_ntop( substr( $packed, 12 ) );
			}
			return inet_ntop( substr( $packed, 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';
		}
		return $ip;
	}

	/**
	 * Whether a string is a valid address or CIDR range.
	 *
	 * @param string $range Address or range.
	 */
	public static function valid_range( string $range ): bool {
		$parts = explode( '/', trim( $range ), 2 );
		$net   = @inet_pton( $parts[0] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $net ) {
			return false;
		}
		if ( 1 === count( $parts ) ) {
			return true;
		}
		$max = strlen( $net ) * 8;
		return ctype_digit( $parts[1] ) && (int) $parts[1] > 0 && (int) $parts[1] <= $max;
	}

	/**
	 * Whether an IP is inside any of the given addresses or CIDR ranges.
	 *
	 * @param string   $ip     IP address.
	 * @param string[] $ranges Addresses or CIDR ranges.
	 */
	public static function ip_in( string $ip, array $ranges ): bool {
		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Invalid input returns false.
		if ( false === $packed ) {
			return false;
		}
		foreach ( $ranges as $range ) {
			$range = trim( (string) $range );
			if ( ! self::valid_range( $range ) ) {
				continue;
			}
			$bits = null;
			if ( false !== strpos( $range, '/' ) ) {
				list( $range, $bits ) = explode( '/', $range, 2 );
				$bits                 = (int) $bits;
			}
			$net = @inet_pton( $range ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $net || strlen( $net ) !== strlen( $packed ) ) {
				continue;
			}
			$max  = strlen( $net ) * 8;
			$bits = null === $bits ? $max : max( 0, min( $max, $bits ) );
			$full = intdiv( $bits, 8 );
			$rest = $bits % 8;
			if ( substr( $net, 0, $full ) !== substr( $packed, 0, $full ) ) {
				continue;
			}
			if ( 0 === $rest ) {
				return true;
			}
			$mask = chr( ( 0xff << ( 8 - $rest ) ) & 0xff );
			if ( ( $net[ $full ] & $mask ) === ( $packed[ $full ] & $mask ) ) {
				return true;
			}
		}
		return false;
	}
}
