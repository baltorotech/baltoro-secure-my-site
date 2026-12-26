<?php
/**
 * File permission and unused plugin checks for the security score.
 *
 * @package SWPH
 */

namespace SWPH\Score;

use SWPH\Admin\ThemesCleanup;
use SWPH\ConfigWriter;
use SWPH\Hardening\Permissions;

defined( 'ABSPATH' ) || exit;

/**
 * These checks only read. Hardening\Permissions changes permissions, and
 * Admin\ThemesCleanup deletes themes, both only when an admin asks.
 */
final class Files {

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
		if ( ! Permissions::apply_here() || null === $path ) {
			return null;
		}
		$mode   = fileperms( $path ) & 0777;
		$status = self::config_status( $mode );
		$own    = Permissions::can_change( $path );
		$help   = $own
			? __( 'Press Fix to keep accounts outside its server group out. The plugin then checks that your site still loads, and puts the old permissions back if it doesn\'t. If a scheduled job or WP-CLI runs under another account, it may lose access.', 'baltoro-secure-my-site' )
			: __( 'The plugin can\'t change this, because the file belongs to another account on the server. Ask your host to set its permissions to 440 or 400, or 640 if your site stops loading.', 'baltoro-secure-my-site' );
		if ( Checks::WARN === $status ) {
			$help .= ' ' . __( 'Many hosts already keep accounts apart, so this is a lower risk.', 'baltoro-secure-my-site' );
		}
		$check = Checks::when_open(
			Checks::FAIL === $status ? __( 'Other accounts on the server may be able to change wp-config.php', 'baltoro-secure-my-site' ) : __( 'Other accounts on the server may be able to read wp-config.php', 'baltoro-secure-my-site' ),
			Checks::make(
				'config',
				__( 'wp-config.php can\'t be read by other accounts', 'baltoro-secure-my-site' ),
				$status,
				3,
				/* translators: %s: permissions such as 644. */
				sprintf( __( 'It holds your database password and secret keys. Its permissions are %s.', 'baltoro-secure-my-site' ), decoct( $mode ) ),
				$own ? 'protect_config' : null,
				$help
			)
		);
		$check['undo'] = Checks::PASS === $status && Permissions::can_undo_config() ? 'protect_config_undo' : null;
		return Checks::about( 'file-permissions-check', $check );
	}

	/**
	 * The folder permissions check.
	 */
	public static function folder_permissions(): ?array {
		if ( ! Permissions::apply_here() ) {
			return null;
		}
		$found = Permissions::open();
		$root  = wp_normalize_path( ABSPATH );
		$names = array();
		foreach ( $found as $path ) {
			$path    = wp_normalize_path( $path );
			$names[] = 0 === strpos( $path, $root ) ? '/' . ltrim( substr( $path, strlen( $root ) ), '/' ) : $path;
		}
		$own = array_filter( $found, array( Permissions::class, 'can_close' ) );
		if ( array() === $own ) {
			$help = __( 'The plugin can\'t change this, because the files belong to another account on the server. Ask your host to set folders to 755 and files to 644. Never use 777.', 'baltoro-secure-my-site' );
		} else {
			$help = __( 'Press Fix to close them, with everything inside. WordPress keeps its own access. If you upload with a separate FTP account, check afterwards that it still works.', 'baltoro-secure-my-site' );
			if ( count( $own ) < count( $found ) ) {
				$help .= ' ' . __( 'Some belong to another account on the server, so your host has to change those.', 'baltoro-secure-my-site' );
			}
		}
		return Checks::about(
			'file-permissions-check',
			Checks::when_open(
				__( 'Anyone on the server can change some of your files', 'baltoro-secure-my-site' ),
				Checks::make(
					'config',
					__( 'No folders or files anyone on the server can change', 'baltoro-secure-my-site' ),
					array() === $found ? Checks::PASS : Checks::FAIL,
					3,
					/* translators: %s: list of paths. */
					array() === $found ? '' : sprintf( __( 'Open to everyone: %s', 'baltoro-secure-my-site' ), implode( ', ', $names ) ),
					array() === $own ? null : 'close_files',
					$help
				)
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
			Checks::when_open(
				__( 'Unused plugins are still installed', 'baltoro-secure-my-site' ),
				Checks::make(
					'config',
					__( 'No unused plugins', 'baltoro-secure-my-site' ),
					array() === $inactive ? Checks::PASS : Checks::WARN,
					2,
					/* translators: %d: number of plugins. */
					array() === $inactive ? '' : sprintf( _n( '%d plugin is installed but not active. Its files can still be attacked.', '%d plugins are installed but not active. Their files can still be attacked.', count( $inactive ), 'baltoro-secure-my-site' ), count( $inactive ) ),
					null,
					__( 'Delete the ones you don\'t need on the Plugins screen. Deleting a plugin can erase its data, so that choice is left to you.', 'baltoro-secure-my-site' ),
					Checks::link( ( is_multisite() ? network_admin_url( 'plugins.php' ) : admin_url( 'plugins.php' ) ) . '?plugin_status=inactive', __( 'Review plugins', 'baltoro-secure-my-site' ) )
				)
			)
		);

		$spare = self::unused_themes();
		$here  = array() !== ThemesCleanup::deletable( $spare ) && ThemesCleanup::available();
		$out[] = Checks::about(
			'file-permissions-check',
			Checks::when_open(
				__( 'Unused themes are still installed', 'baltoro-secure-my-site' ),
				Checks::make(
					'config',
					__( 'No unused themes', 'baltoro-secure-my-site' ),
					array() === $spare ? Checks::PASS : Checks::WARN,
					1,
					/* translators: %s: theme folder names. */
					array() === $spare ? '' : sprintf( __( 'Not in use: %s. Their files can still be attacked.', 'baltoro-secure-my-site' ), implode( ', ', $spare ) ),
					null,
					$here
						? __( 'You choose which ones to delete on the next screen. The theme you use, and one default theme to fall back on, always stay.', 'baltoro-secure-my-site' )
						: __( 'Delete themes you don\'t use under Appearance > Themes. Keep one default theme, such as the newest Twenty-something, to fall back on.', 'baltoro-secure-my-site' ),
					$here ? Checks::link( ThemesCleanup::url(), __( 'Delete unused themes', 'baltoro-secure-my-site' ) ) : array()
				)
			)
		);
		return $out;
	}

	/**
	 * Installed themes this site doesn't use, without the one worth keeping.
	 *
	 * @return string[]
	 */
	public static function unused_themes(): array {
		return self::spare_themes( array_map( 'strval', array_keys( wp_get_themes() ) ), get_stylesheet(), get_template() );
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
