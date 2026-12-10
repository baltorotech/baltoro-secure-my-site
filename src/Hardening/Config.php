<?php
/**
 * The wp-config switches: file editor off, debug display off, admin over HTTPS only.
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

use SWPH\ConfigWriter;
use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The file editor and HTTPS switches work at run time through WordPress's own
 * capability and force_ssl_admin() APIs, so nothing is written to disk and they
 * stop the moment they are switched off. Hiding PHP errors has to happen before
 * plugins load, so that one writes WP_DEBUG_DISPLAY to wp-config.php through
 * the safe writer, which checks the site still loads and undoes the change if not.
 */
final class Config implements Module {

	/**
	 * Marker for the debug block in wp-config.php.
	 */
	const DEBUG_MARKER = 'debug-display';

	/**
	 * Capabilities that open the theme and plugin file editors.
	 */
	const EDITOR_CAPS = array( 'edit_themes', 'edit_plugins', 'edit_files' );

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		if ( ! Settings::module_enabled( 'hardening' ) || Plugin::in_recovery_mode() ) {
			return;
		}
		if ( Settings::get( 'disable_file_editor', false ) ) {
			add_filter( 'map_meta_cap', array( $this, 'no_editor' ), 10, 2 );
		}
		if ( Settings::get( 'force_ssl_admin', false ) && self::https_ready() ) {
			force_ssl_admin( true );
		}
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
				'disable_file_editor' => false,
				'force_ssl_admin'     => false,
			)
		);
	}

	/**
	 * Take away the file editor capabilities from everyone.
	 *
	 * @param string[] $caps Primitive capabilities.
	 * @param string   $cap  Capability being checked.
	 * @return string[]
	 */
	public function no_editor( $caps, $cap ): array {
		if ( in_array( $cap, self::EDITOR_CAPS, true ) ) {
			return array( 'do_not_allow' );
		}
		return (array) $caps;
	}

	/**
	 * Whether the file editor is off, by this plugin or by DISALLOW_FILE_EDIT.
	 */
	public static function editor_off(): bool {
		if ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) {
			return true;
		}
		if ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) {
			return true;
		}
		return (bool) Settings::get( 'disable_file_editor', false ) && Settings::module_enabled( 'hardening' );
	}

	/**
	 * Whether both the site and admin addresses use HTTPS, so forcing it is safe.
	 */
	public static function https_ready(): bool {
		return 0 === strpos( (string) get_option( 'siteurl' ), 'https://' ) && 0 === strpos( (string) get_option( 'home' ), 'https://' );
	}

	/**
	 * Whether the admin area is HTTPS only.
	 */
	public static function ssl_admin_on(): bool {
		return ( defined( 'FORCE_SSL_ADMIN' ) && FORCE_SSL_ADMIN ) || force_ssl_admin();
	}

	/**
	 * Whether PHP errors can show on pages: WP_DEBUG is on and WP_DEBUG_DISPLAY is not false.
	 */
	public static function errors_shown(): bool {
		if ( ! defined( 'WP_DEBUG' ) || ! WP_DEBUG ) {
			return false;
		}
		return ! defined( 'WP_DEBUG_DISPLAY' ) || false !== WP_DEBUG_DISPLAY;
	}

	/**
	 * Whether the debug log is written inside the public wp-content folder.
	 */
	public static function public_debug_log(): bool {
		if ( ! defined( 'WP_DEBUG' ) || ! WP_DEBUG || ! defined( 'WP_DEBUG_LOG' ) || ! WP_DEBUG_LOG ) {
			return false;
		}
		if ( true === WP_DEBUG_LOG || in_array( strtolower( (string) WP_DEBUG_LOG ), array( '1', 'true' ), true ) ) {
			return true;
		}
		$log = wp_normalize_path( (string) WP_DEBUG_LOG );
		return 0 === strpos( $log, wp_normalize_path( ABSPATH ) ) || 0 === strpos( $log, wp_normalize_path( WP_CONTENT_DIR ) );
	}

	/**
	 * Whether our WP_DEBUG_DISPLAY block is in wp-config.php.
	 */
	public static function debug_block_present(): bool {
		$path = ConfigWriter::path( ConfigWriter::WP_CONFIG );
		if ( null === $path || ! is_readable( $path ) ) {
			return false;
		}
		$content = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		return false !== strpos( $content, ConfigWriter::begin_marker( ConfigWriter::WP_CONFIG, self::DEBUG_MARKER ) );
	}

	/**
	 * Hide PHP errors from visitors by adding WP_DEBUG_DISPLAY false to wp-config.php.
	 *
	 * @return true|\WP_Error
	 */
	public static function hide_errors() {
		$path    = ConfigWriter::path( ConfigWriter::WP_CONFIG );
		$content = null === $path || ! is_readable( $path ) ? '' : (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		if ( self::defined_elsewhere( $content, 'WP_DEBUG_DISPLAY' ) ) {
			// Our line only takes effect when the constant isn't set yet, so say where to change it.
			return new \WP_Error( 'swph_defined_elsewhere', __( 'WP_DEBUG_DISPLAY is already set in wp-config.php. Change that line to false instead.', 'baltoro-secure-my-site' ) );
		}
		return ConfigWriter::write_block( ConfigWriter::WP_CONFIG, self::DEBUG_MARKER, (string) ConfigWriter::define_line( 'WP_DEBUG_DISPLAY', false ) );
	}

	/**
	 * Whether wp-config.php defines a constant outside our own blocks.
	 *
	 * @param string $content  wp-config.php content.
	 * @param string $constant Constant name.
	 */
	public static function defined_elsewhere( string $content, string $constant ): bool {
		$without = ConfigWriter::remove_block( $content, ConfigWriter::WP_CONFIG, self::DEBUG_MARKER );
		$without = null === $without ? $content : $without;
		return (bool) preg_match( '/define\s*\(\s*[\'"]' . preg_quote( $constant, '/' ) . '[\'"]/i', $without );
	}

	/**
	 * Remove our WP_DEBUG_DISPLAY line again.
	 *
	 * @return true|\WP_Error
	 */
	public static function show_errors() {
		if ( ! self::debug_block_present() ) {
			return true;
		}
		return ConfigWriter::delete_block( ConfigWriter::WP_CONFIG, self::DEBUG_MARKER );
	}
}
