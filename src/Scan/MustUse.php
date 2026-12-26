<?php
/**
 * Watches must-use plugins and drop-ins, two places malware likes to hide.
 *
 * @package SWPH
 */

namespace SWPH\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Files in wp-content/mu-plugins and drop-ins such as object-cache.php run on
 * every request and don't show on the Plugins screen with a switch. The owner
 * reviews the list once; after that, any new, changed or removed file shows in
 * the security score until they review it again.
 */
final class MustUse {

	/**
	 * Option holding the reviewed list: file path to hash.
	 */
	const OPTION = 'swph_mu_reviewed';

	/**
	 * Our own approvals file, which is checked against the copy in the plugin instead.
	 */
	const OWN_FILE = 'swph-gate.php';

	/**
	 * Current files: path relative to wp-content to SHA-256 hash.
	 *
	 * @return array<string,string>
	 */
	public static function current(): array {
		$files = array();
		if ( defined( 'WPMU_PLUGIN_DIR' ) && is_dir( WPMU_PLUGIN_DIR ) ) {
			foreach ( (array) glob( trailingslashit( WPMU_PLUGIN_DIR ) . '*.php' ) as $path ) {
				$path = (string) $path;
				if ( self::OWN_FILE === basename( $path ) && self::own_file_intact( $path ) ) {
					continue;
				}
				$files[ 'mu-plugins/' . basename( $path ) ] = (string) hash_file( 'sha256', $path );
			}
		}
		if ( ! function_exists( '_get_dropins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( array_keys( _get_dropins() ) as $dropin ) {
			$path = trailingslashit( WP_CONTENT_DIR ) . $dropin;
			if ( is_file( $path ) ) {
				$files[ $dropin ] = (string) hash_file( 'sha256', $path );
			}
		}
		ksort( $files );
		return $files;
	}

	/**
	 * Whether our approvals file matches the copy shipped with the plugin.
	 *
	 * @param string $path Installed file.
	 */
	private static function own_file_intact( string $path ): bool {
		$shipped = SWPH_DIR . 'mu-plugin/gate/' . self::OWN_FILE;
		return is_file( $shipped ) && hash_file( 'sha256', $shipped ) === hash_file( 'sha256', $path );
	}

	/**
	 * Differences between two file lists.
	 *
	 * @param array<string,string> $reviewed Reviewed list.
	 * @param array<string,string> $now      Current list.
	 * @return array{added:string[],changed:string[],removed:string[]}
	 */
	public static function diff( array $reviewed, array $now ): array {
		$changed = array();
		foreach ( array_intersect_key( $now, $reviewed ) as $file => $hash ) {
			if ( ! hash_equals( (string) $reviewed[ $file ], (string) $hash ) ) {
				$changed[] = (string) $file;
			}
		}
		return array(
			'added'   => array_map( 'strval', array_keys( array_diff_key( $now, $reviewed ) ) ),
			'changed' => $changed,
			'removed' => array_map( 'strval', array_keys( array_diff_key( $reviewed, $now ) ) ),
		);
	}

	/**
	 * The reviewed list, or null if the owner never reviewed one.
	 *
	 * @return array<string,string>|null
	 */
	public static function reviewed(): ?array {
		$stored = get_option( self::OPTION, null );
		return is_array( $stored ) ? $stored : null;
	}

	/**
	 * Mark the current files as reviewed.
	 */
	public static function review(): void {
		update_option( self::OPTION, self::current(), false );
	}
}
