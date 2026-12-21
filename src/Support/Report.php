<?php
/**
 * Builds the support report an admin can send or copy from the Get help page.
 *
 * @package SWPH
 */

namespace SWPH\Support;

use SWPH\Plugin;
use SWPH\Request;
use SWPH\Score\Checks;
use SWPH\Score\Score;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The report is a list of sections, each a list of label and value rows. The
 * admin sees every row before anything is sent, and can leave any section out.
 *
 * It never holds secrets: no passwords, keys, salts or wp-config.php values, no
 * custom login address, no IP addresses, no user names or emails. Text settings
 * that could hold something private are reported only as "set" or "not set".
 */
final class Report {

	/**
	 * Most rows kept in one section.
	 */
	const MAX_ROWS = 200;

	/**
	 * Longest value kept, in characters.
	 */
	const MAX_VALUE = 300;

	/**
	 * Most log lines kept.
	 */
	const MAX_LOG_LINES = 30;

	/**
	 * Text settings whose values are fixed words, safe to report as they are.
	 */
	const ENUM_SETTINGS = array( 'xmlrpc_mode', 'app_passwords', 'locked_default_role', 'ip_header' );

	/**
	 * List settings that hold role names, safe to report as they are.
	 */
	const ROLE_SETTINGS = array( 'twofa_roles', 'app_passwords_roles' );

	/**
	 * Section keys, in display order.
	 */
	const SECTIONS = array( 'site', 'environment', 'protections', 'score', 'plugins', 'errors' );

	/**
	 * Every section with its rows. Empty sections are left out.
	 *
	 * @return array<string,array{title:string,hint:string,rows:array<int,array{0:string,1:string}>}>
	 */
	public static function sections(): array {
		$sections = array(
			'site'        => array(
				'title' => __( 'Site address', 'baltoro-secure-my-site' ),
				'hint'  => __( 'So we can tell which site you mean.', 'baltoro-secure-my-site' ),
				'rows'  => self::site(),
			),
			'environment' => array(
				'title' => __( 'Server and WordPress', 'baltoro-secure-my-site' ),
				'hint'  => __( 'Versions of WordPress, PHP, the database and the web server.', 'baltoro-secure-my-site' ),
				'rows'  => self::environment(),
			),
			'protections' => array(
				'title' => __( 'Plugin settings', 'baltoro-secure-my-site' ),
				'hint'  => __( 'Which protections are on. Your login address and IP lists are never included.', 'baltoro-secure-my-site' ),
				'rows'  => self::settings_rows( Settings::all() ),
			),
			'score'       => array(
				'title' => __( 'Security score', 'baltoro-secure-my-site' ),
				'hint'  => __( 'Your score and the names of checks that are not passing.', 'baltoro-secure-my-site' ),
				'rows'  => self::score(),
			),
			'plugins'     => array(
				'title' => __( 'Active plugins and theme', 'baltoro-secure-my-site' ),
				'hint'  => __( 'Names and versions, to spot conflicts.', 'baltoro-secure-my-site' ),
				'rows'  => self::plugins(),
			),
			'errors'      => array(
				'title' => __( 'Recent errors from this plugin', 'baltoro-secure-my-site' ),
				'hint'  => __( 'Lines from your debug log that mention this plugin, with server paths shortened.', 'baltoro-secure-my-site' ),
				'rows'  => self::errors(),
			),
		);

		foreach ( $sections as $key => $section ) {
			$sections[ $key ]['rows'] = self::clean_rows( $section['rows'] );
			if ( empty( $sections[ $key ]['rows'] ) ) {
				unset( $sections[ $key ] );
			}
		}
		return $sections;
	}

	/**
	 * Site and WordPress addresses.
	 *
	 * @return array<int,array{0:string,1:string}>
	 */
	private static function site(): array {
		$rows = array( array( __( 'Site', 'baltoro-secure-my-site' ), home_url( '/' ) ) );
		if ( untrailingslashit( site_url() ) !== untrailingslashit( home_url() ) ) {
			$rows[] = array( __( 'WordPress address', 'baltoro-secure-my-site' ), site_url( '/' ) );
		}
		return $rows;
	}

	/**
	 * Versions and server facts.
	 *
	 * @return array<int,array{0:string,1:string}>
	 */
	private static function environment(): array {
		global $wpdb;

		$yes = __( 'yes', 'baltoro-secure-my-site' );
		$no  = __( 'no', 'baltoro-secure-my-site' );

		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '';
		$database = is_object( $wpdb ) && method_exists( $wpdb, 'db_server_info' ) ? self::database( (string) $wpdb->db_server_info() ) : '';

		$extensions = array();
		foreach ( array( 'curl', 'openssl', 'sodium', 'mbstring', 'zip', 'intl' ) as $extension ) {
			$extensions[] = $extension . ( extension_loaded( $extension ) ? '' : ' ' . __( '(missing)', 'baltoro-secure-my-site' ) );
		}

		$disabled = array();
		foreach ( array_keys( (array) ( get_defined_constants( true )['user'] ?? array() ) ) as $constant ) {
			if ( 0 === strpos( (string) $constant, 'SWPH_DISABLE_' ) && constant( $constant ) ) {
				$disabled[] = (string) $constant;
			}
		}

		$rows = array(
			array( __( 'Plugin version', 'baltoro-secure-my-site' ), SWPH_VERSION ),
			array( __( 'Pro add-on', 'baltoro-secure-my-site' ), defined( 'BSMSP_VERSION' ) ? (string) BSMSP_VERSION : __( 'not active', 'baltoro-secure-my-site' ) ),
			array( __( 'WordPress', 'baltoro-secure-my-site' ), get_bloginfo( 'version' ) ),
			array( 'PHP', PHP_VERSION ),
			array( __( 'Database', 'baltoro-secure-my-site' ), $database ),
			array( __( 'Web server', 'baltoro-secure-my-site' ), $software ),
			array( __( 'Operating system', 'baltoro-secure-my-site' ), PHP_OS_FAMILY ),
			array( __( 'Multisite', 'baltoro-secure-my-site' ), is_multisite() ? ( Settings::is_network() ? __( 'yes, network active', 'baltoro-secure-my-site' ) : __( 'yes, active on this site', 'baltoro-secure-my-site' ) ) : $no ),
			array( __( 'Language', 'baltoro-secure-my-site' ), get_locale() ),
			array( 'HTTPS', is_ssl() ? $yes : $no ),
			array( __( 'Memory limit', 'baltoro-secure-my-site' ), ( defined( 'WP_MEMORY_LIMIT' ) ? WP_MEMORY_LIMIT : '' ) . ' / PHP ' . ini_get( 'memory_limit' ) ),
			array( __( 'Max execution time', 'baltoro-secure-my-site' ), (string) ini_get( 'max_execution_time' ) ),
			array( __( 'Persistent object cache', 'baltoro-secure-my-site' ), wp_using_ext_object_cache() ? $yes : $no ),
			array( 'WP_DEBUG', defined( 'WP_DEBUG' ) && WP_DEBUG ? $yes : $no ),
			array( 'WP_DEBUG_LOG', defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG ? $yes : $no ),
			array( 'DISABLE_WP_CRON', defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ? $yes : $no ),
			array( __( 'Proxy or CDN not set up', 'baltoro-secure-my-site' ), Request::proxy_unconfigured() ? $yes : $no ),
			array( __( 'Recovery mode', 'baltoro-secure-my-site' ), Plugin::in_recovery_mode() ? $yes : $no ),
			array( __( 'Turned off in wp-config.php', 'baltoro-secure-my-site' ), $disabled ? implode( ', ', $disabled ) : __( 'nothing', 'baltoro-secure-my-site' ) ),
			array( __( 'PHP extensions', 'baltoro-secure-my-site' ), implode( ', ', $extensions ) ),
		);
		return $rows;
	}

	/**
	 * Database name and version from the server's version string.
	 *
	 * @param string $info Such as "5.5.5-10.11.6-MariaDB-0ubuntu0.24.04.1" or "8.0.36".
	 */
	public static function database( string $info ): string {
		if ( '' === $info ) {
			return '';
		}
		if ( preg_match( '/(\d+\.\d+\.\d+)-MariaDB/i', $info, $match ) ) {
			return 'MariaDB ' . $match[1];
		}
		if ( preg_match( '/^(\d+\.\d+\.\d+)/', $info, $match ) ) {
			return 'MySQL ' . $match[1];
		}
		return $info;
	}

	/**
	 * Plugin settings, with anything that could be private reduced to a word.
	 *
	 * @param array $settings Every setting, as Settings::all() returns them.
	 * @return array<int,array{0:string,1:string}>
	 */
	public static function settings_rows( array $settings ): array {
		$rows = array();
		ksort( $settings );
		foreach ( $settings as $key => $value ) {
			$key = (string) $key;
			if ( is_bool( $value ) ) {
				$shown = $value ? 'on' : 'off';
			} elseif ( is_int( $value ) || is_float( $value ) ) {
				$shown = (string) $value;
			} elseif ( is_array( $value ) ) {
				if ( in_array( $key, self::ROLE_SETTINGS, true ) ) {
					$roles = array_filter( array_map( 'strval', $value ), array( __CLASS__, 'is_word' ) );
					$shown = $roles ? implode( ', ', $roles ) : 'none';
				} else {
					/* translators: %d: number of entries in a list setting. */
					$shown = sprintf( _n( '%d entry', '%d entries', count( $value ), 'baltoro-secure-my-site' ), count( $value ) );
				}
			} elseif ( is_string( $value ) && in_array( $key, self::ENUM_SETTINGS, true ) && ( '' === $value || self::is_word( $value ) ) ) {
				$shown = '' === $value ? 'none' : $value;
			} else {
				$shown = ( '' === $value || null === $value ) ? 'not set' : 'set';
			}
			$rows[] = array( $key, $shown );
		}
		return $rows;
	}

	/**
	 * Whether a value is a short plain word, such as a role or mode name.
	 *
	 * @param string $value Value.
	 */
	public static function is_word( string $value ): bool {
		return 1 === preg_match( '/^[A-Za-z0-9_-]{1,40}$/', $value );
	}

	/**
	 * Score and the names of checks that are not passing.
	 *
	 * Only check names and states go in. Details are left out because some of
	 * them name users, such as the unexpected-admin check.
	 *
	 * @return array<int,array{0:string,1:string}>
	 */
	private static function score(): array {
		$checks = Checks::all();
		$counts = Score::counts( $checks );
		$rows   = array(
			array( __( 'Score', 'baltoro-secure-my-site' ), Score::of( $checks ) . ' / 100' ),
			array(
				__( 'Checks', 'baltoro-secure-my-site' ),
				sprintf(
					/* translators: 1: failing checks, 2: warnings, 3: passing checks. */
					__( '%1$d failing, %2$d warnings, %3$d passing', 'baltoro-secure-my-site' ),
					(int) ( $counts[ Checks::FAIL ] ?? 0 ),
					(int) ( $counts[ Checks::WARN ] ?? 0 ),
					(int) ( $counts[ Checks::PASS ] ?? 0 )
				),
			),
		);
		foreach ( $checks as $check ) {
			$status = (string) ( $check['status'] ?? '' );
			if ( Checks::FAIL === $status || Checks::WARN === $status ) {
				$rows[] = array( (string) $check['title'], $status );
			}
		}
		return $rows;
	}

	/**
	 * Active plugins, must-use plugins, drop-ins and the theme.
	 *
	 * @return array<int,array{0:string,1:string}>
	 */
	private static function plugins(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$rows   = array();
		$theme  = wp_get_theme();
		$rows[] = array( __( 'Theme', 'baltoro-secure-my-site' ), $theme->get( 'Name' ) . ' ' . $theme->get( 'Version' ) );
		if ( $theme->parent() ) {
			$rows[] = array( __( 'Parent theme', 'baltoro-secure-my-site' ), $theme->parent()->get( 'Name' ) . ' ' . $theme->parent()->get( 'Version' ) );
		}

		$active = (array) get_option( 'active_plugins', array() );
		if ( is_multisite() ) {
			$active = array_merge( $active, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
		}
		$all = get_plugins();
		foreach ( array_unique( $active ) as $file ) {
			if ( isset( $all[ $file ] ) ) {
				$rows[] = array( (string) $all[ $file ]['Name'], (string) $all[ $file ]['Version'] );
			}
		}
		foreach ( get_mu_plugins() as $data ) {
			/* translators: %s: plugin name. */
			$rows[] = array( sprintf( __( '%s (must-use)', 'baltoro-secure-my-site' ), (string) $data['Name'] ), (string) $data['Version'] );
		}
		foreach ( array_keys( get_dropins() ) as $file ) {
			$rows[] = array( (string) $file, __( 'drop-in', 'baltoro-secure-my-site' ) );
		}
		return $rows;
	}

	/**
	 * Recent debug log lines about this plugin.
	 *
	 * @return array<int,array{0:string,1:string}>
	 */
	private static function errors(): array {
		if ( ! defined( 'WP_DEBUG_LOG' ) || ! WP_DEBUG_LOG ) {
			return array();
		}
		// One log serves the whole network, so only a super admin may send from it.
		if ( is_multisite() && ! is_super_admin() ) {
			return array();
		}
		$path = is_string( WP_DEBUG_LOG ) && '' !== WP_DEBUG_LOG && ! in_array( strtolower( WP_DEBUG_LOG ), array( '1', 'true' ), true ) ? WP_DEBUG_LOG : WP_CONTENT_DIR . '/debug.log';
		if ( ! is_file( $path ) || ! is_readable( $path ) ) {
			return array();
		}
		$size = (int) filesize( $path );
		// Read only the end of the log: it can be very large.
		$text = file_get_contents( $path, false, null, max( 0, $size - 262144 ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		if ( false === $text ) {
			return array();
		}
		$rows = array();
		$hide = array( (string) Settings::get( 'login_slug', '' ) );
		foreach ( self::log_lines( $text, basename( SWPH_DIR ), ABSPATH, $hide ) as $index => $line ) {
			$rows[] = array( (string) ( $index + 1 ), $line );
		}
		return $rows;
	}

	/**
	 * The last log lines that mention our folder, with private bits removed.
	 *
	 * @param string   $text    Log text.
	 * @param string   $needle  Our plugin folder name.
	 * @param string   $abspath WordPress root path, shortened to "[site]/".
	 * @param string[] $hide    Private words, such as the custom login address, replaced with "[login]".
	 * @return string[]
	 */
	public static function log_lines( string $text, string $needle, string $abspath, array $hide = array() ): array {
		if ( '' === $needle ) {
			return array();
		}
		$lines = array();
		foreach ( preg_split( '/\r\n|\r|\n/', $text ) as $line ) {
			if ( false === strpos( $line, '/' . $needle . '/' ) ) {
				continue;
			}
			if ( '' !== $abspath ) {
				$line = str_replace( rtrim( $abspath, '/' ) . '/', '[site]/', $line );
			}
			foreach ( $hide as $word ) {
				if ( '' !== $word ) {
					$line = str_ireplace( $word, '[login]', $line );
				}
			}
			// Stack frames can carry argument values, such as a password.
			$line    = (string) preg_replace( '/^(#\d+ .*?: [^\s(]+)\(.*\)$/', '$1(...)', $line );
			$line    = (string) preg_replace( '/[^\s@]+@[^\s@]+\.[A-Za-z]{2,}/', '[email]', $line );
			$line    = (string) preg_replace_callback(
				'/(?<![0-9A-Fa-f:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?![0-9A-Fa-f:])/',
				static function ( $found ) {
					return false !== filter_var( $found[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? '[ip]' : $found[0];
				},
				$line
			);
			$line    = (string) preg_replace( '/\b(?:\d{1,3}\.){3}\d{1,3}\b/', '[ip]', $line );
			$line    = (string) preg_replace( '#/(?:home|Users|var/www|srv)/[^/\s]+/#', '/[home]/', $line );
			$lines[] = $line;
		}
		return array_slice( $lines, - self::MAX_LOG_LINES );
	}

	/**
	 * Trim rows to plain single-line text of a sane length.
	 *
	 * @param array $rows Rows.
	 * @return array<int,array{0:string,1:string}>
	 */
	public static function clean_rows( array $rows ): array {
		$out = array();
		foreach ( array_slice( $rows, 0, self::MAX_ROWS ) as $row ) {
			if ( ! is_array( $row ) || ! isset( $row[0], $row[1] ) ) {
				continue;
			}
			$out[] = array( self::clean( (string) $row[0], 100 ), self::clean( (string) $row[1], self::MAX_VALUE ) );
		}
		return $out;
	}

	/**
	 * One line of plain text, cut to a length.
	 *
	 * @param string $text Text.
	 * @param int    $max  Longest length in characters.
	 */
	public static function clean( string $text, int $max ): string {
		$text = trim( (string) preg_replace( '/[\x00-\x1F\x7F]+/u', ' ', wp_strip_all_tags( $text ) ) );
		return function_exists( 'mb_substr' ) ? mb_substr( $text, 0, $max ) : substr( $text, 0, $max );
	}

	/**
	 * A section as plain text, for the preview and the copied report.
	 *
	 * @param array $section Section with title and rows.
	 */
	public static function section_text( array $section ): string {
		$width = 0;
		foreach ( $section['rows'] as $row ) {
			$width = max( $width, function_exists( 'mb_strlen' ) ? mb_strlen( $row[0] ) : strlen( $row[0] ) );
		}
		$width = min( $width, 32 );
		$lines = array( '## ' . $section['title'] );
		foreach ( $section['rows'] as $row ) {
			$pad     = max( 0, $width - ( function_exists( 'mb_strlen' ) ? mb_strlen( $row[0] ) : strlen( $row[0] ) ) );
			$lines[] = $row[0] . ':' . str_repeat( ' ', $pad + 1 ) . $row[1];
		}
		return implode( "\n", $lines );
	}

	/**
	 * The JSON body sent to BaltoroTech.
	 *
	 * @param string $message  What went wrong, as the admin wrote it.
	 * @param string $name     Name to greet the admin by.
	 * @param string $reply_to Email for our answer.
	 * @param array  $sections Sections from sections().
	 * @param array  $keys     Keys the admin chose to include.
	 * @return array
	 */
	public static function payload( string $message, string $name, string $reply_to, array $sections, array $keys ): array {
		$included = array();
		foreach ( self::SECTIONS as $key ) {
			if ( isset( $sections[ $key ] ) && in_array( $key, $keys, true ) ) {
				$included[] = array(
					'key'   => $key,
					'title' => $sections[ $key ]['title'],
					'rows'  => $sections[ $key ]['rows'],
				);
			}
		}
		return array(
			'schema'   => 1,
			'plugin'   => SWPH_VERSION,
			'message'  => $message,
			'name'     => $name,
			'reply_to' => $reply_to,
			'sections' => $included,
		);
	}
}
