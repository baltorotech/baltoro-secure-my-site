<?php
/**
 * File permission and unused plugin checks for the security score.
 *
 * @package SWPH
 */

namespace SWPH\Score;

use SWPH\ConfigWriter;

defined( 'ABSPATH' ) || exit;

/**
 * These checks only read. They explain the fix rather than changing
 * permissions or deleting anything, because both can break a site in ways the
 * plugin can't undo.
 */
final class Files {

	/**
	 * Whether permission bits mean anything here. Windows reports made-up values.
	 */
	public static function permissions_apply(): bool {
		return '\\' !== DIRECTORY_SEPARATOR;
	}

	/**
	 * Status for wp-config.php permission bits.
	 *
	 * @param int $mode Permission bits, such as 0644.
	 */
	public static function config_status( int $mode ): string {
		if ( $mode & 0022 ) {
			return Checks::FAIL;
		}
		return ( $mode & 0004 ) ? Checks::WARN : Checks::PASS;
	}

	/**
	 * The wp-config.php permissions check.
	 */
	public static function config_permissions(): ?array {
		$path = ConfigWriter::path( ConfigWriter::WP_CONFIG );
		if ( ! self::permissions_apply() || null === $path ) {
			return null;
		}
		$mode   = fileperms( $path ) & 0777;
		$status = self::config_status( $mode );
		return Checks::about(
			'file-permissions-check',
			Checks::make(
				'config',
				__( 'wp-config.php can\'t be read by other accounts', 'baltoro-secure-my-site' ),
				$status,
				3,
				/* translators: %s: permissions such as 644. */
				sprintf( __( 'Its permissions are %s.', 'baltoro-secure-my-site' ), decoct( $mode ) ),
				null,
				Checks::FAIL === $status
					? __( 'Other accounts on the server can change it. Ask your host to set its permissions to 440 or 400, or 640 if your site stops loading.', 'baltoro-secure-my-site' )
					: __( 'Ask your host to set its permissions to 440 or 400, or 640 if your site stops loading. Many hosts already keep accounts apart, so this is a lower risk.', 'baltoro-secure-my-site' )
			)
		);
	}

	/**
	 * Folders and files that anyone on the server can write to.
	 *
	 * @param string[] $paths Paths to check.
	 * @return string[]
	 */
	public static function world_writable( array $paths ): array {
		$out = array();
		foreach ( $paths as $path ) {
			if ( file_exists( $path ) && ( fileperms( $path ) & 0002 ) ) {
				$out[] = $path;
			}
		}
		return $out;
	}

	/**
	 * The folder permissions check.
	 */
	public static function folder_permissions(): ?array {
		if ( ! self::permissions_apply() ) {
			return null;
		}
		$uploads = wp_upload_dir( null, false );
		$paths   = array( ABSPATH, ABSPATH . 'wp-admin', ABSPATH . WPINC, WP_CONTENT_DIR, WP_PLUGIN_DIR, get_theme_root(), (string) $uploads['basedir'], ABSPATH . 'index.php', ABSPATH . '.htaccess' );
		$found   = self::world_writable( array_unique( array_filter( $paths ) ) );
		$root    = wp_normalize_path( ABSPATH );
		$names   = array();
		foreach ( $found as $path ) {
			$path    = wp_normalize_path( $path );
			$names[] = 0 === strpos( $path, $root ) ? '/' . ltrim( substr( $path, strlen( $root ) ), '/' ) : $path;
		}
		return Checks::about(
			'file-permissions-check',
			Checks::make(
				'config',
				__( 'No folders or files anyone on the server can change', 'baltoro-secure-my-site' ),
				array() === $found ? Checks::PASS : Checks::FAIL,
				3,
				/* translators: %s: list of paths. */
				array() === $found ? '' : sprintf( __( 'Writable by everyone: %s', 'baltoro-secure-my-site' ), implode( ', ', $names ) ),
				null,
				__( 'Ask your host to set folders to 755 and files to 644. Never use 777.', 'baltoro-secure-my-site' )
			)
		);
	}

	/**
	 * Inactive plugins and themes. They still get attacked, because their files stay on the server.
	 *
	 * @return array[]
	 */
	public static function unused(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$active = (array) get_option( 'active_plugins', array() );
		if ( is_multisite() ) {
			$active = array_merge( $active, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
		}
		$inactive = array_diff( array_keys( get_plugins() ), $active );
		$out      = array();
		$out[]    = Checks::about(
			'file-permissions-check',
			Checks::make(
				'config',
				__( 'No unused plugins', 'baltoro-secure-my-site' ),
				array() === $inactive ? Checks::PASS : Checks::WARN,
				2,
				/* translators: %d: number of plugins. */
				array() === $inactive ? '' : sprintf( _n( '%d plugin is installed but not active.', '%d plugins are installed but not active.', count( $inactive ), 'baltoro-secure-my-site' ), count( $inactive ) ),
				null,
				__( 'Delete plugins you don\'t use from the Plugins screen. Their files can still be attacked while they are switched off.', 'baltoro-secure-my-site' )
			)
		);

		$spare = self::spare_themes( array_keys( wp_get_themes() ), get_stylesheet(), get_template() );
		$out[] = Checks::about(
			'file-permissions-check',
			Checks::make(
				'config',
				__( 'No unused themes', 'baltoro-secure-my-site' ),
				array() === $spare ? Checks::PASS : Checks::WARN,
				1,
				/* translators: %s: theme folder names. */
				array() === $spare ? '' : sprintf( __( 'Not in use: %s', 'baltoro-secure-my-site' ), implode( ', ', $spare ) ),
				null,
				__( 'Delete themes you don\'t use under Appearance > Themes. Keep one default theme, such as the newest Twenty-something, to fall back on.', 'baltoro-secure-my-site' )
			)
		);
		return $out;
	}

	/**
	 * Themes that could be deleted: not the active one or its parent, and not the
	 * newest default theme, which is worth keeping as a fallback.
	 *
	 * @param string[] $themes     Installed theme folders.
	 * @param string   $stylesheet Active theme.
	 * @param string   $template   Active parent theme.
	 * @return string[]
	 */
	public static function spare_themes( array $themes, string $stylesheet, string $template ): array {
		$spare    = array_values( array_diff( $themes, array( $stylesheet, $template ) ) );
		$defaults = array_values( preg_grep( '/^twenty[a-z-]+$/', $spare ) );
		if ( array() !== $defaults && ! preg_match( '/^twenty[a-z-]+$/', $stylesheet ) && ! preg_match( '/^twenty[a-z-]+$/', $template ) ) {
			usort(
				$defaults,
				static function ( $a, $b ) {
					return self::default_year( $b ) <=> self::default_year( $a );
				}
			);
			$spare = array_values( array_diff( $spare, array( $defaults[0] ) ) );
		}
		return $spare;
	}

	/**
	 * Rough release order of a default theme, from its name.
	 *
	 * @param string $theme Folder, such as twentytwentyfive.
	 */
	public static function default_year( string $theme ): int {
		$words = array(
			'ten'         => 2010,
			'eleven'      => 2011,
			'twelve'      => 2012,
			'thirteen'    => 2013,
			'fourteen'    => 2014,
			'fifteen'     => 2015,
			'sixteen'     => 2016,
			'seventeen'   => 2017,
			'eighteen'    => 2018,
			'nineteen'    => 2019,
			'twenty'      => 2020,
			'twentyone'   => 2021,
			'twentytwo'   => 2022,
			'twentythree' => 2023,
			'twentyfour'  => 2024,
			'twentyfive'  => 2025,
			'twentysix'   => 2026,
			'twentyseven' => 2027,
			'twentyeight' => 2028,
		);
		$rest  = substr( $theme, 6 );
		return $words[ $rest ] ?? 0;
	}
}
