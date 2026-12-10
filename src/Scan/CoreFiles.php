<?php
/**
 * Compares WordPress core files with the official checksums from WordPress.org.
 *
 * @package SWPH
 */

namespace SWPH\Scan;

use SWPH\Module;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The check asks api.wordpress.org for the list of core file checksums, the same
 * service WordPress uses for updates. It only runs when the owner presses the
 * button, or daily if they turn that on, so nothing is sent without consent.
 * Only the WordPress version and language are sent.
 */
final class CoreFiles implements Module {

	/**
	 * Option holding the last result.
	 */
	const OPTION = 'swph_core_scan';

	/**
	 * Most file names listed per group, to keep the result small.
	 */
	const LIST_MAX = 50;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		if ( Settings::get( 'core_scan_daily', false ) ) {
			add_action( 'swph_daily', array( __CLASS__, 'run' ) );
			if ( ! wp_next_scheduled( 'swph_daily' ) ) {
				wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'swph_daily' );
			}
		}
	}

	/**
	 * Setting defaults.
	 *
	 * @param array $defaults Defaults.
	 */
	public static function defaults( array $defaults ): array {
		return array_merge( $defaults, array( 'core_scan_daily' => false ) );
	}

	/**
	 * Compare files on disk with a checksum list.
	 *
	 * @param string               $root      WordPress folder.
	 * @param array<string,string> $checksums Relative path to MD5.
	 * @param string[]             $on_disk   Relative paths of PHP files found in wp-admin and wp-includes.
	 * @return array{modified:string[],missing:string[],extra:string[]}
	 */
	public static function compare( string $root, array $checksums, array $on_disk ): array {
		$modified = array();
		$missing  = array();
		foreach ( $checksums as $file => $md5 ) {
			$file = (string) $file;
			// wp-content is the site's own folder, and its bundled themes and plugins change with updates.
			if ( 0 === strpos( $file, 'wp-content/' ) ) {
				continue;
			}
			$path = $root . $file;
			if ( ! is_file( $path ) ) {
				$missing[] = $file;
			} elseif ( ! hash_equals( (string) $md5, (string) md5_file( $path ) ) ) {
				$modified[] = $file;
			}
		}
		$extra = array_values( array_diff( $on_disk, array_keys( $checksums ) ) );
		sort( $extra );
		return array(
			'modified' => $modified,
			'missing'  => $missing,
			'extra'    => $extra,
		);
	}

	/**
	 * PHP files in wp-admin and wp-includes, relative to the WordPress folder.
	 *
	 * @param string $root WordPress folder.
	 * @return string[]
	 */
	public static function core_php_files( string $root ): array {
		$out = array();
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			if ( ! is_dir( $root . $dir ) ) {
				continue;
			}
			$iterator = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $root . $dir, \FilesystemIterator::SKIP_DOTS ) );
			foreach ( $iterator as $file ) {
				if ( $file->isFile() && preg_match( '/\.(php[0-9]?|phtml|phar)$/i', $file->getFilename() ) ) {
					$out[] = ltrim( str_replace( '\\', '/', substr( $file->getPathname(), strlen( $root ) ) ), '/' );
				}
			}
		}
		return $out;
	}

	/**
	 * Run the check and store the result.
	 *
	 * @return array The result.
	 */
	public static function run(): array {
		global $wp_version, $wp_local_package;
		require_once ABSPATH . 'wp-admin/includes/update.php';

		$locale    = empty( $wp_local_package ) ? 'en_US' : (string) $wp_local_package;
		$checksums = get_core_checksums( $wp_version, $locale );
		if ( ! is_array( $checksums ) && 'en_US' !== $locale ) {
			$checksums = get_core_checksums( $wp_version, 'en_US' );
		}

		$result = array(
			'time'    => time(),
			'version' => (string) $wp_version,
		);
		if ( ! is_array( $checksums ) || array() === $checksums ) {
			$result['error'] = __( 'WordPress.org could not be reached, or has no checksums for this version. Try again later.', 'baltoro-secure-my-site' );
		} else {
			$diff = self::compare( ABSPATH, $checksums, self::core_php_files( ABSPATH ) );
			foreach ( $diff as $group => $files ) {
				$result[ $group . '_count' ] = count( $files );
				$result[ $group ]            = array_slice( $files, 0, self::LIST_MAX );
			}
		}
		update_option( self::OPTION, $result, false );
		return $result;
	}

	/**
	 * The last result, or null.
	 *
	 * @return array|null
	 */
	public static function last(): ?array {
		$stored = get_option( self::OPTION, null );
		return is_array( $stored ) ? $stored : null;
	}
}
