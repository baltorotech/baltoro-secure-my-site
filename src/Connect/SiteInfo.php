<?php
/**
 * What Connect shares about the site.
 *
 * @package SWPH
 */

namespace SWPH\Connect;

use SWPH\Score\Checks;
use SWPH\Score\Score;

defined( 'ABSPATH' ) || exit;

/**
 * Builds the site details sent with connect and the weekly heartbeat. Only
 * the fields in FIELDS ever leave: no admin email, usernames, IP addresses,
 * paths or settings values. The name and email of the person who opted in
 * are added by the caller, and only to the calls that need them.
 */
final class SiteInfo {

	/**
	 * Every field the payload may have. The opt-in screen, the privacy
	 * policy text and the readme list the same fields.
	 */
	const FIELDS = array( 'url', 'title', 'wp', 'php', 'plugin', 'locale', 'multisite', 'server', 'score', 'on', 'pro', 'extensions', 'plugins', 'themes' );

	/**
	 * Most plugins or themes listed.
	 */
	const MAX_ITEMS = 500;

	/**
	 * The payload for this site.
	 *
	 * @param bool       $extensions Whether the admin left the plugins and themes list on.
	 * @param array|null $checks     Score checks, or null to run them.
	 * @return array<string,mixed>
	 */
	public static function collect( bool $extensions, ?array $checks = null ): array {
		$checks = null === $checks ? Checks::all() : $checks;
		$on     = array();
		foreach ( $checks as $check ) {
			if ( Checks::PASS === ( $check['status'] ?? '' ) && is_string( $check['fix'] ?? null ) ) {
				$on[] = $check['fix'];
			}
		}
		$facts = array(
			'url'        => home_url( '/' ),
			'title'      => (string) get_bloginfo( 'name' ),
			'wp'         => (string) get_bloginfo( 'version' ),
			'php'        => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
			'plugin'     => defined( 'SWPH_VERSION' ) ? SWPH_VERSION : '',
			'locale'     => (string) get_locale(),
			'multisite'  => is_multisite(),
			'server'     => self::server( isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '' ),
			'score'      => Score::of( $checks ),
			'on'         => $on,
			'pro'        => defined( 'BSMSP_VERSION' ),
			'extensions' => $extensions,
		);
		if ( $extensions ) {
			$facts['plugins'] = self::plugins();
			$facts['themes']  = self::themes();
		}
		return self::build( $facts );
	}

	/**
	 * Keep only the allowed fields, in their allowed shapes.
	 *
	 * @param array<string,mixed> $facts Raw facts.
	 * @return array<string,mixed>
	 */
	public static function build( array $facts ): array {
		$out = array(
			'url'        => esc_url_raw( (string) ( $facts['url'] ?? '' ) ),
			'title'      => self::text( (string) ( $facts['title'] ?? '' ), 200 ),
			'wp'         => self::major_minor( (string) ( $facts['wp'] ?? '' ) ),
			'php'        => self::major_minor( (string) ( $facts['php'] ?? '' ) ),
			'plugin'     => self::version( (string) ( $facts['plugin'] ?? '' ) ),
			'locale'     => preg_replace( '/[^A-Za-z0-9_\-]/', '', substr( (string) ( $facts['locale'] ?? '' ), 0, 20 ) ),
			'multisite'  => (bool) ( $facts['multisite'] ?? false ),
			'server'     => in_array( $facts['server'] ?? '', array( 'apache', 'nginx', 'litespeed' ), true ) ? $facts['server'] : 'other',
			'score'      => max( 0, min( 100, (int) ( $facts['score'] ?? 0 ) ) ),
			'on'         => array(),
			'pro'        => (bool) ( $facts['pro'] ?? false ),
			'extensions' => (bool) ( $facts['extensions'] ?? false ),
		);
		foreach ( (array) ( $facts['on'] ?? array() ) as $key ) {
			if ( is_string( $key ) && 1 === preg_match( '/^[a-z0-9_]{1,40}$/', $key ) ) {
				$out['on'][] = $key;
			}
		}
		$out['on'] = array_values( array_unique( $out['on'] ) );
		if ( $out['extensions'] ) {
			$out['plugins'] = self::items( (array) ( $facts['plugins'] ?? array() ) );
			$out['themes']  = self::items( (array) ( $facts['themes'] ?? array() ) );
		}
		return $out;
	}

	/**
	 * The web server family.
	 *
	 * @param string $software SERVER_SOFTWARE.
	 */
	public static function server( string $software ): string {
		$software = strtolower( $software );
		foreach ( array( 'litespeed', 'nginx', 'apache' ) as $name ) {
			if ( false !== strpos( $software, $name ) ) {
				return $name;
			}
		}
		return 'other';
	}

	/**
	 * Installed plugins: folder name (or file name) and version.
	 *
	 * @return array<int,array{slug:string,version:string}>
	 */
	private static function plugins(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out = array();
		foreach ( (array) get_plugins() as $file => $data ) {
			$file  = (string) $file;
			$slug  = false === strpos( $file, '/' ) ? basename( $file, '.php' ) : dirname( $file );
			$out[] = array(
				'slug'    => $slug,
				'version' => (string) ( $data['Version'] ?? '' ),
			);
		}
		return $out;
	}

	/**
	 * Installed themes: folder name and version.
	 *
	 * @return array<int,array{slug:string,version:string}>
	 */
	private static function themes(): array {
		$out = array();
		foreach ( (array) wp_get_themes() as $slug => $theme ) {
			$out[] = array(
				'slug'    => (string) $slug,
				'version' => is_object( $theme ) && method_exists( $theme, 'get' ) ? (string) $theme->get( 'Version' ) : '',
			);
		}
		return $out;
	}

	/**
	 * Clean slug and version pairs.
	 *
	 * @param array $items Raw items.
	 * @return array<int,array{slug:string,version:string}>
	 */
	private static function items( array $items ): array {
		$out = array();
		foreach ( $items as $item ) {
			if ( ! is_array( $item ) ) {
				continue;
			}
			$slug = preg_replace( '/[^A-Za-z0-9._\-]/', '', substr( (string) ( $item['slug'] ?? '' ), 0, 100 ) );
			if ( '' === $slug ) {
				continue;
			}
			$out[] = array(
				'slug'    => $slug,
				'version' => self::version( (string) ( $item['version'] ?? '' ) ),
			);
			if ( count( $out ) >= self::MAX_ITEMS ) {
				break;
			}
		}
		return $out;
	}

	/**
	 * "6.7" from "6.7.1".
	 *
	 * @param string $version Version.
	 */
	private static function major_minor( string $version ): string {
		return 1 === preg_match( '/^(\d+)\.(\d+)/', $version, $m ) ? $m[1] . '.' . $m[2] : '';
	}

	/**
	 * A version string: digits, letters, dots and dashes only.
	 *
	 * @param string $version Version.
	 */
	private static function version( string $version ): string {
		return (string) preg_replace( '/[^A-Za-z0-9.\-+]/', '', substr( $version, 0, 40 ) );
	}

	/**
	 * Plain text of at most $max characters.
	 *
	 * @param string $text Text.
	 * @param int    $max  Length.
	 */
	private static function text( string $text, int $max ): string {
		$text = trim( wp_strip_all_tags( $text ) );
		return function_exists( 'mb_substr' ) ? mb_substr( $text, 0, $max ) : substr( $text, 0, $max );
	}
}
