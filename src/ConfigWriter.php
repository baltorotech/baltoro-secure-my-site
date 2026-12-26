<?php
/**
 * The only code allowed to change .htaccess or wp-config.php.
 *
 * Every write: takes a database lock and a file lock, refuses anything it can't
 * do safely, changes only the lines between our own markers, replaces the file in
 * one rename, checks the site still loads, and puts the old content back if it
 * doesn't. No copy of the file is ever saved, because wp-config.php holds the
 * site's keys and salts.
 *
 * This class uses PHP's own file functions instead of WP_Filesystem because it
 * needs flock() and a single atomic rename(), which WP_Filesystem doesn't offer.
 * phpcs:disable WordPress.WP.AlternativeFunctions
 *
 * @package SWPH
 */

namespace SWPH;

defined( 'ABSPATH' ) || exit;

/**
 * Safe, reversible edits to server config files.
 */
final class ConfigWriter {

	const HTACCESS  = 'htaccess';
	const WP_CONFIG = 'wp-config';
	const USER_INI  = 'user-ini';

	/**
	 * Lock option name.
	 */
	const LOCK = 'swph_writer_lock';

	/**
	 * Seconds after which a lock left by a dead request can be taken over.
	 */
	const LOCK_TTL = 60;

	/**
	 * The server set with use_server(), or ''.
	 *
	 * @var string
	 */
	private static $server = '';

	/**
	 * Token for the lock this request holds.
	 *
	 * @var string|null
	 */
	private static $lock_token = null;

	/**
	 * Start marker for a block.
	 *
	 * @param string $type   File type.
	 * @param string $marker Block name.
	 */
	public static function begin_marker( string $type, string $marker ): string {
		return self::comment( $type ) . 'BEGIN SWPH ' . $marker;
	}

	/**
	 * End marker for a block.
	 *
	 * @param string $type   File type.
	 * @param string $marker Block name.
	 */
	public static function end_marker( string $type, string $marker ): string {
		return self::comment( $type ) . 'END SWPH ' . $marker;
	}

	/**
	 * The comment prefix of a file type.
	 *
	 * @param string $type File type.
	 */
	private static function comment( string $type ): string {
		if ( self::WP_CONFIG === $type ) {
			return '// ';
		}
		return self::USER_INI === $type ? '; ' : '# ';
	}

	/**
	 * A safe define() line for wp-config.php. Only constant-like names and scalar values.
	 *
	 * @param string          $name  Constant name.
	 * @param bool|int|string $value Constant value.
	 * @return string|null Null if the name or value is not allowed.
	 */
	public static function define_line( string $name, $value ): ?string {
		if ( ! preg_match( '/^[A-Z][A-Z0-9_]{1,63}$/D', $name ) ) {
			return null;
		}
		if ( is_bool( $value ) ) {
			$literal = $value ? 'true' : 'false';
		} elseif ( is_int( $value ) ) {
			$literal = (string) $value;
		} elseif ( is_string( $value ) && preg_match( '/^[A-Za-z0-9 _.:\/@-]{0,200}$/D', $value ) ) {
			$literal = "'" . $value . "'";
		} else {
			return null;
		}
		return "if ( ! defined( '" . $name . "' ) ) { define( '" . $name . "', " . $literal . ' ); }';
	}

	/**
	 * Whether a block body is allowed in a file type.
	 *
	 * No body may contain our marker words. In wp-config.php every line must be a
	 * define_line() result, so nothing but safe constants can ever be written there.
	 *
	 * @param string $type  File type.
	 * @param string $block Block body.
	 */
	public static function valid_body( string $type, string $block ): bool {
		if ( false !== strpos( $block, 'SWPH ' ) && preg_match( '/(BEGIN|END) SWPH /', $block ) ) {
			return false;
		}
		if ( self::WP_CONFIG !== $type ) {
			return true;
		}
		$define = "/^if \\( ! defined\\( '([A-Z][A-Z0-9_]{1,63})' \\) \\) \\{ define\\( '\\1', (true|false|-?[0-9]+|'[A-Za-z0-9 _.:\\/@-]{0,200}') \\); \\}$/D";
		foreach ( preg_split( '/\R/', trim( $block ) ) as $line ) {
			if ( ! preg_match( $define, $line ) ) {
				return false;
			}
		}
		return '' !== trim( $block );
	}

	/**
	 * Put a block into file content, replacing any older copy of the same block.
	 *
	 * In .htaccess the block goes at the top, before the WordPress rewrite block, so
	 * our deny rules run first. In wp-config.php it goes above the "stop editing" line,
	 * or above the line that loads wp-settings.php.
	 *
	 * @param string $content Current file content.
	 * @param string $type    File type.
	 * @param string $marker  Block name, lower-case letters, digits and dashes.
	 * @param string $block   Block body, without markers.
	 * @return string|null New content, or null if the block can't be placed safely.
	 */
	public static function insert_block( string $content, string $type, string $marker, string $block ): ?string {
		if ( ! preg_match( '/^[a-z0-9-]{1,40}$/D', $marker ) || ! self::valid_body( $type, $block ) ) {
			return null;
		}
		$content = self::remove_block( $content, $type, $marker );
		if ( null === $content ) {
			return null;
		}
		$wrapped = self::begin_marker( $type, $marker ) . "\n" . rtrim( $block ) . "\n" . self::end_marker( $type, $marker ) . "\n";

		if ( self::HTACCESS === $type ) {
			return $wrapped . ( '' === trim( $content ) ? '' : "\n" . ltrim( $content ) );
		}
		if ( self::USER_INI === $type ) {
			return ( '' === trim( $content ) ? '' : rtrim( $content ) . "\n\n" ) . $wrapped;
		}

		$lines = preg_split( '/(?<=\n)/', $content );
		foreach ( array( '/^\s*\/\*\s*That\'s all, stop editing!/', '/^\s*require(_once)?\s*\(?\s*ABSPATH\s*\.\s*[\'"]wp-settings\.php[\'"]\s*\)?\s*;/' ) as $anchor ) {
			foreach ( $lines as $i => $line ) {
				if ( preg_match( $anchor, $line ) ) {
					array_splice( $lines, $i, 0, array( $wrapped . "\n" ) );
					return implode( '', $lines );
				}
			}
		}
		return null;
	}

	/**
	 * Remove a block and its markers from file content.
	 *
	 * Works line by line, so it never fails on large files. Markers must be whole
	 * lines. A start marker without an end marker means the file was edited by hand,
	 * so nothing is removed and null is returned.
	 *
	 * @param string $content File content.
	 * @param string $type    File type.
	 * @param string $marker  Block name.
	 * @return string|null Content without the block, or null if the block is broken.
	 */
	public static function remove_block( string $content, string $type, string $marker ): ?string {
		$begin = self::begin_marker( $type, $marker );
		$end   = self::end_marker( $type, $marker );
		$lines = preg_split( '/(?<=\n)/', $content );
		$out   = array();
		$count = count( $lines );

		for ( $i = 0; $i < $count; $i++ ) {
			if ( rtrim( $lines[ $i ], "\r\n" ) !== $begin ) {
				$out[] = $lines[ $i ];
				continue;
			}
			$close = null;
			for ( $j = $i + 1; $j < $count; $j++ ) {
				if ( rtrim( $lines[ $j ], "\r\n" ) === $end ) {
					$close = $j;
					break;
				}
			}
			if ( null === $close ) {
				return null;
			}
			$i = $close;
			// Drop one blank line we added after the block.
			if ( isset( $lines[ $i + 1 ] ) && '' === trim( $lines[ $i + 1 ] ) ) {
				++$i;
			}
		}
		return implode( '', $out );
	}

	/**
	 * Path to a config file, or null if it can't be worked out safely.
	 *
	 * @param string $type File type.
	 */
	public static function path( string $type ): ?string {
		if ( self::HTACCESS === $type ) {
			// get_home_path() relies on SCRIPT_FILENAME, which is wrong under WP-CLI and cron.
			if ( untrailingslashit( home_url() ) === untrailingslashit( site_url() ) ) {
				return ABSPATH . '.htaccess';
			}
			if ( is_admin() && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
				require_once ABSPATH . 'wp-admin/includes/file.php';
				return get_home_path() . '.htaccess';
			}
			return null;
		}
		if ( self::USER_INI === $type ) {
			$htaccess = self::path( self::HTACCESS );
			return null === $htaccess ? null : dirname( $htaccess ) . '/.user.ini';
		}
		if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
			return ABSPATH . 'wp-config.php';
		}
		$parent = dirname( ABSPATH ) . '/wp-config.php';
		// WordPress allows wp-config.php one level up, unless that folder is another install.
		if ( file_exists( $parent ) && ! file_exists( dirname( ABSPATH ) . '/wp-settings.php' ) ) {
			return $parent;
		}
		return null;
	}

	/**
	 * Say which server runs the site, for WP-CLI, where nothing else tells.
	 *
	 * @param string $server apache or litespeed, or '' to work it out again.
	 */
	public static function use_server( string $server ): void {
		self::$server = in_array( $server, array( 'apache', 'litespeed' ), true ) ? $server : '';
	}

	/**
	 * Whether this server reads .htaccess files.
	 */
	public static function supports_htaccess(): bool {
		global $is_apache;
		if ( '' !== self::$server ) {
			return true;
		}
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '';
		return ! empty( $is_apache ) || false !== stripos( $software, 'litespeed' );
	}

	/**
	 * Write or replace a block, with a health check and rollback.
	 *
	 * @param string $type   File type.
	 * @param string $marker Block name.
	 * @param string $block  Block body.
	 * @return true|\WP_Error
	 */
	public static function write_block( string $type, string $marker, string $block ) {
		return self::change(
			$type,
			static function ( string $content ) use ( $type, $marker, $block ) {
				return self::insert_block( $content, $type, $marker, $block );
			}
		);
	}

	/**
	 * Remove a block, with a health check and rollback.
	 *
	 * @param string      $type   File type.
	 * @param string      $marker Block name.
	 * @param string|null $path   The file, when known from when the block was
	 *                            written (.htaccess or .user.ini only).
	 * @return true|\WP_Error
	 */
	public static function delete_block( string $type, string $marker, ?string $path = null ) {
		return self::change(
			$type,
			static function ( string $content ) use ( $type, $marker ) {
				return self::remove_block( $content, $type, $marker );
			},
			true,
			$path
		);
	}

	/**
	 * Apply a change to a config file safely.
	 *
	 * @param string      $type      File type.
	 * @param callable    $transform Takes the old content and returns new content, or null to refuse.
	 * @param bool        $removing  Only taking our own block out: allowed even where the server
	 *                               can't be detected (WP-CLI and cron have no SERVER_SOFTWARE).
	 * @param string|null $known     Path to use instead of working it out (see delete_block()).
	 * @return true|\WP_Error
	 */
	private static function change( string $type, callable $transform, bool $removing = false, ?string $known = null ) {
		if ( self::HTACCESS === $type && ! $removing && ! self::supports_htaccess() ) {
			return self::error( 'swph_no_htaccess', __( 'This server does not use .htaccess files. Copy the rules shown into your server configuration instead.', 'baltoro-secure-my-site' ) );
		}
		$path = self::path( $type );
		if ( null !== $known && self::WP_CONFIG !== $type && basename( $known ) === ( self::HTACCESS === $type ? '.htaccess' : '.user.ini' ) ) {
			$path = $known;
		}
		if ( null === $path ) {
			return self::error( 'swph_no_file', __( 'The configuration file could not be found safely, so nothing was changed.', 'baltoro-secure-my-site' ) );
		}
		$dir    = dirname( $path );
		$exists = file_exists( $path );

		require_once ABSPATH . 'wp-admin/includes/file.php';
		if ( 'direct' !== get_filesystem_method( array(), $dir ) ) {
			return self::error( 'swph_no_fs', __( 'WordPress cannot write files directly on this server. Copy the rules shown into the file by hand instead.', 'baltoro-secure-my-site' ) );
		}
		if ( ( $exists && ! is_writable( $path ) ) || ( ! $exists && ( self::WP_CONFIG === $type || ! is_writable( $dir ) ) ) ) {
			return self::error( 'swph_not_writable', __( 'The configuration file is read-only, so nothing was changed. That is a good sign: copy the rules shown into it by hand.', 'baltoro-secure-my-site' ) );
		}
		if ( ! self::lock() ) {
			return self::error( 'swph_locked', __( 'Another change is being saved. Please try again in a minute.', 'baltoro-secure-my-site' ) );
		}

		$handle = $exists ? fopen( $path, 'r' ) : false;
		if ( $handle ) {
			// Same lock core's insert_with_markers() takes, so neither overwrites the other.
			flock( $handle, LOCK_EX );
		}

		try {
			$old = $exists ? file_get_contents( $path ) : '';
			if ( false === $old || ( self::WP_CONFIG === $type && '' === trim( $old ) ) ) {
				return self::error( 'swph_read_failed', __( 'The configuration file could not be read, so nothing was changed.', 'baltoro-secure-my-site' ) );
			}
			$new = $transform( $old );
			if ( null === $new ) {
				return self::error( 'swph_cannot_place', __( 'The change could not be made safely in this file, so nothing was changed.', 'baltoro-secure-my-site' ) );
			}
			if ( $new === $old ) {
				return true;
			}
			if ( self::WP_CONFIG === $type && ( '' === trim( $new ) || ! self::parses( $new ) ) ) {
				return self::error( 'swph_invalid_result', __( 'The change would have broken wp-config.php, so nothing was changed.', 'baltoro-secure-my-site' ) );
			}

			$written = self::atomic_write( $path, $new );
			if ( is_wp_error( $written ) ) {
				return $written;
			}

			if ( ! self::site_healthy() ) {
				$restored = $exists ? self::atomic_write( $path, $old ) : unlink( $path );
				if ( true !== $restored ) {
					return self::error(
						'swph_rollback_failed',
						sprintf(
							/* translators: 1: file path, 2: start marker line, 3: end marker line. */
							__( 'Your site stopped responding after the change and it could not be undone automatically. Open %1$s and delete the lines from %2$s to %3$s.', 'baltoro-secure-my-site' ),
							$path,
							'BEGIN SWPH',
							'END SWPH'
						)
					);
				}
				return self::error( 'swph_rolled_back', __( 'Your site stopped responding after the change, so it was undone automatically.', 'baltoro-secure-my-site' ) );
			}

			do_action( 'swph_config_changed', $type, $path );
			return true;
		} finally {
			if ( $handle ) {
				flock( $handle, LOCK_UN );
				fclose( $handle );
			}
			self::unlock();
		}
	}

	/**
	 * Whether PHP code parses.
	 *
	 * @param string $code PHP source.
	 */
	public static function parses( string $code ): bool {
		try {
			token_get_all( $code, TOKEN_PARSE );
			return true;
		} catch ( \ParseError $e ) {
			return false;
		}
	}

	/**
	 * Replace a file in one rename. The temp file is a .php file with the target's
	 * permissions set before any content goes in, so it is never served as text or
	 * readable by other accounts. On failure the original is untouched.
	 *
	 * @param string $path    Target file.
	 * @param string $content New content.
	 * @return true|\WP_Error
	 */
	private static function atomic_write( string $path, string $content ) {
		$perms = file_exists( $path ) ? ( fileperms( $path ) & 0777 ) : 0644;
		$tmp   = dirname( $path ) . '/.swph-' . wp_generate_password( 12, false ) . '.tmp.php';
		$fail  = self::error( 'swph_write_failed', __( 'The configuration file could not be written, so nothing was changed.', 'baltoro-secure-my-site' ) );

		if ( false === file_put_contents( $tmp, '' ) ) {
			return $fail;
		}
		chmod( $tmp, $perms );
		if ( strlen( $content ) !== file_put_contents( $tmp, $content ) || file_get_contents( $tmp ) !== $content ) {
			unlink( $tmp );
			return $fail;
		}
		// rename() replaces the target in one step, so there is never a moment without the file.
		if ( ! rename( $tmp, $path ) ) {
			unlink( $tmp );
			return $fail;
		}
		// Make PHP read the new wp-config.php on the next request. Without this, a
		// server that caches compiled PHP (OPcache) can keep running the old file
		// for seconds, or until restarted where timestamps aren't checked, and miss
		// a new SWPH_GATE_KEY.
		if ( function_exists( 'wp_opcache_invalidate' ) ) {
			wp_opcache_invalidate( $path, true );
		}
		return true;
	}

	/**
	 * Load the home page and the login page, bypassing page caches, and check
	 * neither fails with a server error.
	 *
	 * A loopback that can't connect at all is treated as healthy, since many hosts
	 * block loopback requests. wp-config.php changes are also parse-checked before
	 * writing, so a blocked loopback can't hide a syntax error there.
	 */
	public static function site_healthy(): bool {
		/**
		 * Filters whether to run the post-write health check.
		 *
		 * @param bool $check Whether to check.
		 */
		if ( ! apply_filters( 'swph_writer_health_check', true ) ) {
			return true;
		}
		$args = array(
			'timeout'     => 10,
			'redirection' => 3,
			'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- Core filter.
			'headers'     => array( 'Cache-Control' => 'no-cache' ),
		);
		$bust = wp_generate_password( 12, false );
		foreach ( array( home_url( '/' ), site_url( 'wp-login.php' ) ) as $url ) {
			$response = wp_remote_get( add_query_arg( 'swph_hc', $bust, $url ), $args );
			if ( ! is_wp_error( $response ) && (int) wp_remote_retrieve_response_code( $response ) >= 500 ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Take the write lock with a single INSERT IGNORE, so two requests can't both win.
	 * A lock older than LOCK_TTL is taken over.
	 */
	private static function lock(): bool {
		global $wpdb;
		$token = wp_generate_password( 20, false );
		$value = time() . '|' . $token;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s AND CAST(SUBSTRING_INDEX(option_value, '|', 1) AS UNSIGNED) < %d", self::LOCK, time() - self::LOCK_TTL ) );
		$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'off')", self::LOCK, $value ) );
		// phpcs:enable

		if ( 1 !== (int) $wpdb->rows_affected ) {
			return false;
		}
		wp_cache_delete( self::LOCK, 'options' );
		self::$lock_token = $value;
		return true;
	}

	/**
	 * Release the write lock, but only if it is still ours.
	 */
	private static function unlock(): void {
		global $wpdb;
		if ( null === self::$lock_token ) {
			return;
		}
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s", self::LOCK, self::$lock_token ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		wp_cache_delete( self::LOCK, 'options' );
		self::$lock_token = null;
	}

	/**
	 * Build an error.
	 *
	 * @param string $code    Error code.
	 * @param string $message Message for the site owner.
	 */
	private static function error( string $code, string $message ): \WP_Error {
		return new \WP_Error( $code, $message );
	}
}
