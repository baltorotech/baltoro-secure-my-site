<?php
/**
 * Finds and closes file permissions that are too open.
 *
 * This class uses PHP's own file functions instead of WP_Filesystem because it
 * has to read the owner and the exact mode of each file, without following links.
 * phpcs:disable WordPress.WP.AlternativeFunctions
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

use SWPH\ConfigWriter;

defined( 'ABSPATH' ) || exit;

/**
 * Fixes only ever take access away, and only on files PHP's own account owns.
 * That account keeps its access, so WordPress goes on reading and writing them.
 */
final class Permissions {

	/**
	 * Option: folders the last run could not finish, see pending().
	 */
	const PENDING = 'swph_perms_pending';

	/**
	 * Option: wp-config.php's permissions before and after our change.
	 */
	const CONFIG = 'swph_config_mode';

	/**
	 * Seconds one press of the button may spend.
	 */
	const SECONDS = 10;

	/**
	 * The account PHP runs as: null before it is worked out, false if it can't be.
	 *
	 * @var int|false|null
	 */
	private static $account = null;

	/**
	 * Whether permission bits mean anything here. Windows reports made-up values.
	 */
	public static function apply_here(): bool {
		return '\\' !== DIRECTORY_SEPARATOR;
	}

	/**
	 * The account PHP runs as, or null if it can't be worked out.
	 */
	private static function account(): ?int {
		if ( null === self::$account ) {
			self::$account = false;
			if ( function_exists( 'posix_geteuid' ) ) {
				self::$account = posix_geteuid();
			} elseif ( function_exists( 'tmpfile' ) ) {
				// A file PHP has just made belongs to the account PHP runs as.
				$handle = tmpfile();
				if ( $handle ) {
					$stat          = fstat( $handle );
					self::$account = $stat ? (int) $stat['uid'] : false;
					fclose( $handle );
				}
			}
		}
		return false === self::$account ? null : (int) self::$account;
	}

	/**
	 * Whether PHP may change this file's permissions: only its owner can. Never
	 * as root, where another account's trick with a link could reach system files.
	 *
	 * @param string $path File or folder.
	 */
	public static function can_change( string $path ): bool {
		$account = self::account();
		return self::apply_here() && function_exists( 'chmod' ) && null !== $account && 0 !== $account && file_exists( $path ) && fileowner( $path ) === $account;
	}

	/**
	 * The folders and files the check looks at. The value says whether a fix
	 * also closes everything below: not for the site's main folder, which can
	 * hold other sites.
	 *
	 * @return array<string,bool>
	 */
	private static function targets(): array {
		$uploads = wp_upload_dir( null, false );
		$out     = array();
		foreach (
			array(
				array( ABSPATH, false ),
				array( ABSPATH . 'wp-admin', true ),
				array( ABSPATH . WPINC, true ),
				array( WP_CONTENT_DIR, true ),
				array( WP_PLUGIN_DIR, true ),
				array( get_theme_root(), true ),
				array( (string) $uploads['basedir'], true ),
				array( ABSPATH . 'index.php', false ),
				array( ABSPATH . '.htaccess', false ),
			) as $target
		) {
			if ( '' !== $target[0] ) {
				$out[ $target[0] ] = $target[1];
			}
		}
		return $out;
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
	 * Folders the last fix could not finish: more time needed, or something
	 * inside belongs to another account. They count as open until a later run
	 * gets through all of it, because the folder itself no longer shows it.
	 *
	 * @return array<string,array{rest:string[],left:int}> Folder to the subfolders still to do and the items that could not be changed.
	 */
	private static function pending(): array {
		$out = array();
		foreach ( (array) get_site_option( self::PENDING, array() ) as $path => $state ) {
			if ( isset( self::targets()[ $path ] ) && is_array( $state ) && self::can_close( (string) $path ) ) {
				$out[ (string) $path ] = array(
					'rest' => array_filter( (array) ( $state['rest'] ?? array() ), 'is_string' ),
					'left' => (int) ( $state['left'] ?? 0 ),
				);
			}
		}
		return $out;
	}

	/**
	 * Which of the site's main folders and files are open to everyone, or hold
	 * something an earlier fix could not close.
	 *
	 * @return string[]
	 */
	public static function open(): array {
		return array_values( array_unique( array_merge( self::world_writable( array_keys( self::targets() ) ), array_keys( self::pending() ) ) ) );
	}

	/**
	 * Whether PHP can close this folder or file and look through what is in it.
	 *
	 * @param string $path File or folder.
	 */
	public static function can_close( string $path ): bool {
		return self::can_change( $path ) && function_exists( 'scandir' ) && function_exists( 'lstat' ) && function_exists( 'realpath' );
	}

	/**
	 * Whether a result of close() means it did what it could and some files
	 * are still open. The message says what to do next, and the check stays open,
	 * so the admin gets a warning, not an error.
	 *
	 * @param mixed $result Result of a fix.
	 */
	public static function partly_done( $result ): bool {
		return $result instanceof \WP_Error && in_array( $result->get_error_code(), array( 'swph_perms_pending', 'swph_perms_left' ), true );
	}

	/**
	 * Take away everyone's write access from the open folders and files, and
	 * from what is inside them. The owner's and group's access stays as it is.
	 *
	 * @return true|\WP_Error
	 */
	public static function close() {
		$targets = self::targets();
		$before  = self::pending();
		$until   = microtime( true ) + self::SECONDS;
		$pending = array();
		$more    = false;
		$left    = 0;
		foreach ( self::open() as $path ) {
			if ( ! self::can_close( $path ) ) {
				++$left;
				continue;
			}
			$rest   = $before[ $path ]['rest'] ?? array();
			$result = self::tighten( $path, $targets[ $path ], $until, $rest );
			$stuck  = $result['left'] + ( array() === $rest ? 0 : $before[ $path ]['left'] );
			$left  += $stuck;
			$more   = $more || array() !== $result['rest'];
			if ( $stuck > 0 || array() !== $result['rest'] ) {
				$pending[ $path ] = array(
					'rest' => $result['rest'],
					'left' => $stuck,
				);
			}
		}
		clearstatcache();
		if ( array() === $pending ) {
			delete_site_option( self::PENDING );
		} else {
			update_site_option( self::PENDING, $pending );
		}
		if ( $more ) {
			return new \WP_Error( 'swph_perms_pending', __( 'There are too many files to do in one go. The ones done so far are safe. Press Fix again to carry on.', 'baltoro-secure-my-site' ) );
		}
		if ( $left > 0 ) {
			return new \WP_Error(
				'swph_perms_left',
				sprintf(
					/* translators: %d: number of files and folders. */
					_n( 'The plugin closed everything it is allowed to change. %d file or folder is left, because the server does not let the plugin change it. It probably belongs to another account. Ask your host to set folders to 755 and files to 644, then press Fix again.', 'The plugin closed everything it is allowed to change. %d files and folders are left, because the server does not let the plugin change them. They probably belong to another account. Ask your host to set folders to 755 and files to 644, then press Fix again.', $left, 'baltoro-secure-my-site' ),
					$left
				)
			);
		}
		return true;
	}

	/**
	 * Take away everyone's write access from one file, or from a folder and what
	 * is in it.
	 *
	 * Each folder is closed before its contents are looked at, and folders that
	 * belong to someone else are never entered. That keeps other accounts from
	 * swapping a file for a link between reading its mode and setting it. An
	 * account that can write through the group still could, which is why this
	 * never runs as root (see can_change()).
	 *
	 * @param string   $path  File or folder that PHP owns.
	 * @param bool     $deep  Whether to go into subfolders.
	 * @param float    $until Time to stop at, as from microtime( true ).
	 * @param string[] $rest  Subfolders left by an earlier run, to carry on with.
	 * @return array{rest:string[],left:int} Subfolders still to do, and how many items it could not change.
	 */
	public static function tighten( string $path, bool $deep, float $until, array $rest = array() ): array {
		$left = 0;
		$real = realpath( $path );
		if ( false === $real ) {
			return array(
				'rest' => array(),
				'left' => 1,
			);
		}
		// Saved subfolders count only while they are still real folders inside this one.
		$stack = array_values(
			array_filter(
				$rest,
				static function ( $dir ) use ( $real ) {
					return 0 === strpos( $dir, $real . '/' ) && realpath( $dir ) === $dir;
				}
			)
		);
		if ( array() === $stack ) {
			$stack = array( $real );
		}
		while ( array() !== $stack && microtime( true ) <= $until ) {
			$dir = array_pop( $stack );
			if ( ! self::tighten_one( $dir ) ) {
				++$left;
				continue;
			}
			if ( ! is_dir( $dir ) || is_link( $dir ) || self::account() !== fileowner( $dir ) ) {
				continue;
			}
			$names = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A refusal is counted and reported.
			if ( ! is_array( $names ) ) {
				++$left;
				continue;
			}
			foreach ( array_diff( $names, array( '.', '..' ) ) as $name ) {
				$item = $dir . '/' . $name;
				if ( is_link( $item ) ) {
					continue;
				}
				if ( is_dir( $item ) ) {
					if ( $deep ) {
						$stack[] = $item;
					}
				} elseif ( ! self::tighten_one( $item ) ) {
					++$left;
				}
			}
		}
		return array(
			'rest' => $stack,
			'left' => $left,
		);
	}

	/**
	 * Take away everyone's write access from one file or folder.
	 *
	 * @param string $path File or folder.
	 * @return bool False if it is still open to everyone.
	 */
	private static function tighten_one( string $path ): bool {
		$stat = @lstat( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- The file may be gone by now.
		if ( ! $stat ) {
			return true;
		}
		// Only plain files and folders: a link's own mode means nothing.
		if ( ! in_array( $stat['mode'] & 0170000, array( 0100000, 0040000 ), true ) || ! ( $stat['mode'] & 0002 ) ) {
			return true;
		}
		if ( self::account() !== $stat['uid'] ) {
			return false;
		}
		return @chmod( $path, $stat['mode'] & 07777 & ~0002 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A refusal is counted and reported.
	}

	/**
	 * Permissions for wp-config.php that keep other accounts out: the owner keeps
	 * its access, the group can only read.
	 *
	 * @param int $mode Current permission bits.
	 */
	public static function config_target( int $mode ): int {
		return $mode & 0750;
	}

	/**
	 * Stop other accounts reading wp-config.php, then check the site still loads.
	 *
	 * @return true|\WP_Error
	 */
	public static function protect_config() {
		$path = ConfigWriter::path( ConfigWriter::WP_CONFIG );
		if ( null === $path || ! self::can_change( $path ) ) {
			return new \WP_Error( 'swph_config_owner', __( 'The plugin can\'t change wp-config.php\'s permissions on this server. Ask your host to do it.', 'baltoro-secure-my-site' ) );
		}
		$old = fileperms( $path ) & 0777;
		$new = self::config_target( $old );
		if ( $new === $old ) {
			return true;
		}
		if ( ! self::set_mode( $path, $new ) ) {
			return new \WP_Error( 'swph_config_mode', __( 'The server refused the change, so nothing was changed. Ask your host to do it.', 'baltoro-secure-my-site' ) );
		}
		if ( ! ConfigWriter::site_healthy() ) {
			self::set_mode( $path, $old );
			return new \WP_Error( 'swph_rolled_back', __( 'Your site stopped responding after the change, so it was undone automatically.', 'baltoro-secure-my-site' ) );
		}
		update_site_option(
			self::CONFIG,
			array(
				'path' => $path,
				'old'  => $old,
				'new'  => $new,
			)
		);
		return true;
	}

	/**
	 * What undoing the wp-config.php change would restore, or null when there is
	 * nothing of ours to undo.
	 *
	 * @return array{path:string,mode:int}|null
	 */
	private static function config_before(): ?array {
		$saved = get_site_option( self::CONFIG, array() );
		$path  = ConfigWriter::path( ConfigWriter::WP_CONFIG );
		if ( ! is_array( $saved ) || ! isset( $saved['path'], $saved['old'], $saved['new'] ) || null === $path || $saved['path'] !== $path ) {
			return null;
		}
		if ( ! self::can_change( $path ) || ( fileperms( $path ) & 0777 ) !== (int) $saved['new'] ) {
			return null;
		}
		return array(
			'path' => $path,
			// Never hand write access back to everyone.
			'mode' => (int) $saved['old'] & 0775,
		);
	}

	/**
	 * Whether our wp-config.php change can be undone.
	 */
	public static function can_undo_config(): bool {
		return null !== self::config_before();
	}

	/**
	 * Put wp-config.php's permissions back to what they were.
	 *
	 * @return true|\WP_Error
	 */
	public static function undo_config() {
		$before = self::config_before();
		if ( null === $before || ! self::set_mode( $before['path'], $before['mode'] ) ) {
			return new \WP_Error( 'swph_config_undo', __( 'The permissions could not be put back. Ask your host to do it.', 'baltoro-secure-my-site' ) );
		}
		delete_site_option( self::CONFIG );
		return true;
	}

	/**
	 * Set a file's permissions, and make PHP open it again on the next request
	 * instead of using its cached copy, so a health check tests the new ones.
	 *
	 * @param string $path File.
	 * @param int    $mode Permission bits.
	 */
	private static function set_mode( string $path, int $mode ): bool {
		$done = @chmod( $path, $mode ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A refusal is reported to the admin.
		clearstatcache( true, $path );
		require_once ABSPATH . 'wp-admin/includes/file.php';
		if ( function_exists( 'wp_opcache_invalidate' ) ) {
			wp_opcache_invalidate( $path, true );
		}
		return $done && ( fileperms( $path ) & 0777 ) === $mode;
	}
}
