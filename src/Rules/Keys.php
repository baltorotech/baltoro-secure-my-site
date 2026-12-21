<?php
/**
 * The public keys that rule feeds must be signed with.
 *
 * @package SWPH
 */

namespace SWPH\Rules;

defined( 'ABSPATH' ) || exit;

/**
 * Trusted Ed25519 public keys, in rotation order.
 *
 * Key k1 signs today. Key k2 is the offline backup: once a site accepts a feed signed
 * with k2, it stops trusting k1 for good (see Feed::verify()), so a leaked k1
 * can't be used against sites that have seen the rotation.
 *
 * No filter, option or setting can add a key. The only exception is the test
 * key, trusted only on a site whose environment type is "local".
 */
final class Keys {

	/**
	 * Production public keys (base64), oldest first. Made offline on
	 * 2026-12-14; the secret halves never leave BaltoroTech's machines. They
	 * must match the Pro add-on's keys (a unit test checks).
	 *
	 * @var array<string,string>
	 */
	const PRODUCTION = array(
		'k1' => 'OpmvF3JP0n3BQrfa1QLpDwrbSZ2GpTDL10V3bYaLzDc=',
		'k2' => 'zc2Yz+BWK8GZhcIX9Djvy+cVVqzVH3n+1rfkNiI+HZo=',
	);

	/**
	 * Keys that verify feeds on this site: production keys, plus the test key
	 * on a local test site.
	 *
	 * @return array<string,string> Key id => raw 32-byte public key.
	 */
	public static function trusted(): array {
		$keys = array();
		foreach ( self::PRODUCTION as $id => $b64 ) {
			$raw = self::decode( $b64 );
			if ( '' !== $raw ) {
				$keys[ $id ] = $raw;
			}
		}
		$test = self::test_key();
		if ( '' !== $test ) {
			$keys['test'] = $test;
		}
		return $keys;
	}

	/**
	 * Production key ids in rotation order.
	 *
	 * @return string[]
	 */
	public static function rotation(): array {
		return array_keys( self::PRODUCTION );
	}

	/**
	 * The test public key, or '' when it isn't trusted here.
	 *
	 * It counts only when SWPH_RULES_TEST_PUBLIC_KEY is defined in
	 * wp-config.php and the site says it is a local one. Anyone who can define
	 * constants can already run PHP, so this adds no new power; the check on
	 * the environment type keeps it from working on a staging site by
	 * accident, and the Firewall page warns while it is in use.
	 */
	public static function test_key(): string {
		if ( ! defined( 'SWPH_RULES_TEST_PUBLIC_KEY' ) || ! function_exists( 'wp_get_environment_type' ) || 'local' !== wp_get_environment_type() ) {
			return '';
		}
		$raw = self::decode( (string) constant( 'SWPH_RULES_TEST_PUBLIC_KEY' ) );
		return in_array( $raw, array_map( array( __CLASS__, 'decode' ), self::PRODUCTION ), true ) ? '' : $raw;
	}

	/**
	 * Decode a base64 public key, or '' when it isn't one.
	 *
	 * @param string $b64 Base64 text.
	 */
	public static function decode( string $b64 ): string {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Key material, not code.
		$raw = base64_decode( $b64, true );
		return ( false !== $raw && 32 === strlen( $raw ) ) ? $raw : '';
	}
}
