<?php
/**
 * Turns the firewall's extended protection on and off.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

use SWPH\ConfigWriter;
use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Extended protection runs the firewall before WordPress loads, through
 * PHP's auto_prepend_file setting:
 *
 * - On Apache with mod_php and on LiteSpeed, a marked block in .htaccess.
 * - With PHP-FPM or CGI (most nginx hosts, many Apache hosts), a marked
 *   block in .user.ini. PHP re-reads it every few minutes, so it starts
 *   working within five minutes.
 * - Anything else: the setting to give the host is shown instead.
 *
 * Three files are involved:
 *
 * - baltoro-firewall.php next to .htaccess: the bootstrap PHP runs first.
 *   It only includes the plugin's Early.php if that file exists, so a
 *   deleted plugin can never break the site. It is never deleted, since a
 *   cached .user.ini or a server that has not re-read .htaccess may still
 *   point at it for a while; on its own it does nothing.
 * - wp-content/swph-firewall/config.php: the mode, allow list, proxy setup
 *   and compiled rules, as JSON behind an exit line. Deleting it turns
 *   extended protection off at once.
 * - wp-content/swph-firewall/queue.php: matches waiting to be added to the
 *   firewall log.
 *
 * The config block is written by ConfigWriter, with its lock, atomic write,
 * health check and rollback. An auto_prepend_file someone else set (for
 * example another firewall) is never replaced.
 */
final class Extended implements Module {

	const OPTION = 'swph_extended';
	const MARKER = 'firewall';
	const BOOT   = 'baltoro-firewall.php';
	const DIR    = 'swph-firewall';
	const ACTION = 'swph_extended';

	/**
	 * Whether settings or rules changed in this request.
	 *
	 * @var bool
	 */
	private static $dirty = false;

	/**
	 * Whether the last enable() couldn't test the bootstrap first.
	 *
	 * @var bool
	 */
	private static $untested = false;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		foreach ( array( Settings::OPTION, RuleSet::OPTION, RuleSet::WATCH ) as $option ) {
			add_action( 'update_option_' . $option, array( __CLASS__, 'changed' ) );
			add_action( 'add_option_' . $option, array( __CLASS__, 'changed' ) );
			add_action( 'update_site_option_' . $option, array( __CLASS__, 'changed' ) );
			add_action( 'add_site_option_' . $option, array( __CLASS__, 'changed' ) );
		}
		add_action( 'swph_settings_reset', array( __CLASS__, 'changed' ) );
		add_action( 'shutdown', array( __CLASS__, 'shutdown' ) );
		add_action( 'admin_init', array( __CLASS__, 'upkeep' ) );
		add_action( 'swph_hourly', array( __CLASS__, 'upkeep' ) );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle' ) );
		// The firewall switched off (or back on) by a constant or recovery
		// mode: bring the early check in line on this request's way out.
		// After a plugin update the built-in rules may differ too.
		$state = self::state();
		if ( self::enabled() && ( ( Firewall::active() ? Firewall::mode() : 'off' ) !== ( $state['mode'] ?? '' ) || SWPH_VERSION !== ( $state['version'] ?? '' ) ) ) {
			self::$dirty = true;
		}
		add_action( 'admin_notices', array( __CLASS__, 'moved_notice' ) );
		add_action( 'network_admin_notices', array( __CLASS__, 'moved_notice' ) );
	}

	/**
	 * Whether the early check ran with the current data file, so the normal
	 * firewall need not check the request again.
	 *
	 * @param string $hash The hash the early check reported.
	 */
	public static function fresh( string $hash ): bool {
		$state = self::state();
		return '' !== $hash && ! empty( $state['on'] ) && hash_equals( (string) ( $state['hash'] ?? '' ), $hash ) && SWPH_VERSION === ( $state['version'] ?? '' );
	}

	/**
	 * PHP runs a baltoro-firewall.php from another folder: the site was moved
	 * or copied (a staging copy, say) along with .htaccess or .user.ini.
	 */
	public static function moved(): bool {
		$other = self::other();
		return '' !== $other && self::BOOT === basename( self::norm( $other ) );
	}

	/**
	 * Tell administrators when the site runs another copy's bootstrap.
	 */
	public static function moved_notice(): void {
		if ( ! self::offered() || ! current_user_can( is_multisite() ? 'manage_network_options' : 'manage_options' ) || ! self::moved() ) {
			return;
		}
		/* translators: %s: file path. */
		$text = sprintf( __( 'Extended protection on this site still points at %s, which belongs to the site this one was moved or copied from. Turn it on again on Baltoro Security > Firewall to point it at this site.', 'baltoro-secure-my-site' ), self::other() );
		echo '<div class="notice notice-warning"><p>' . esc_html( $text ) . ' <a href="' . esc_url( \SWPH\Admin\Page::url( \SWPH\Admin\Page::FIREWALL ) . '#swph-fw-extended' ) . '">' . esc_html__( 'Open Firewall settings', 'baltoro-secure-my-site' ) . '</a></p></div>';
	}

	/**
	 * Stored state: on, method, config hash, mode written, probe token.
	 *
	 * @return array<string,mixed>
	 */
	public static function state(): array {
		$state = get_site_option( self::OPTION, array() );
		return is_array( $state ) ? $state : array();
	}

	/**
	 * Save the state.
	 *
	 * @param array<string,mixed> $state State.
	 */
	private static function save( array $state ): void {
		update_site_option( self::OPTION, $state );
	}

	/**
	 * Whether the admin turned extended protection on.
	 */
	public static function enabled(): bool {
		return ! empty( self::state()['on'] );
	}

	/**
	 * Where the bootstrap file goes: the folder with .htaccess and .user.ini.
	 */
	public static function boot_path(): ?string {
		$htaccess = ConfigWriter::path( ConfigWriter::HTACCESS );
		return null === $htaccess ? null : dirname( $htaccess ) . '/' . self::BOOT;
	}

	/**
	 * The data folder.
	 */
	public static function dir(): string {
		return WP_CONTENT_DIR . '/' . self::DIR;
	}

	/**
	 * How the setting can be written here: htaccess, user-ini, or '' when it
	 * has to be done by hand.
	 */
	public static function method(): string {
		$sapi = PHP_SAPI;
		if ( 'apache2handler' === $sapi || 'litespeed' === $sapi ) {
			return ConfigWriter::supports_htaccess() ? ConfigWriter::HTACCESS : '';
		}
		if ( in_array( $sapi, array( 'cgi-fcgi', 'fpm-fcgi' ), true ) && '' !== (string) ini_get( 'user_ini.filename' ) ) {
			return ConfigWriter::USER_INI;
		}
		return '';
	}

	/**
	 * Whether this site may use extended protection: single sites, and the
	 * network admin of a network-activated multisite.
	 */
	public static function offered(): bool {
		return ( ! is_multisite() || Settings::is_network() ) && Settings::module_enabled( 'firewall' ) && null !== self::boot_path();
	}

	/**
	 * Whether the bootstrap ran for this request.
	 */
	public static function running(): bool {
		return defined( 'SWPH_FIREWALL_EARLY_RAN' );
	}

	/**
	 * A prepend file someone else set up, or ''.
	 */
	public static function other(): string {
		$mine = self::boot_path();
		$now  = (string) ini_get( 'auto_prepend_file' );
		if ( '' !== $now && ( null === $mine || self::norm( $now ) !== self::norm( $mine ) ) ) {
			return $now;
		}
		foreach ( array( ConfigWriter::HTACCESS, ConfigWriter::USER_INI ) as $type ) {
			$path = ConfigWriter::path( $type );
			if ( null === $path || ! is_readable( $path ) ) {
				continue;
			}
			$content = ConfigWriter::remove_block( (string) file_get_contents( $path ), $type, self::MARKER ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
			if ( null !== $content && preg_match( '/^\s*(?:php_value\s+)?auto_prepend_file\s*=?\s*["\']?([^"\'\s]+)/mi', $content, $m ) ) {
				return $m[1];
			}
		}
		return '';
	}

	/**
	 * Where things stand: unsupported, other, off, pending (written, not
	 * running yet), replaced (another plugin's file runs instead), disabled
	 * (our line was commented out) or on.
	 */
	public static function status(): string {
		// Off, yet a block is still in place: PHP still loads the bootstrap.
		if ( ! empty( self::state()['stuck'] ) || ( ! self::enabled() && array() !== self::files() ) ) {
			return 'stuck';
		}
		if ( self::moved() ) {
			return 'moved';
		}
		if ( self::enabled() ) {
			if ( self::running() ) {
				return 'on';
			}
			// Another plugin's file took over (Wordfence does when set to
			// override, and always on some hosts), or our line was commented
			// out (Wordfence does this in .user.ini when it adds its own).
			if ( '' !== self::other() ) {
				return 'replaced';
			}
			return self::line_disabled() ? 'disabled' : 'pending';
		}
		if ( '' !== self::other() ) {
			return 'other';
		}
		return '' === self::method() ? 'unsupported' : 'off';
	}

	/**
	 * The line for a host to add by hand.
	 *
	 * @param string $format htaccess or user-ini; '' for this server's own.
	 */
	public static function manual_line( string $format = '' ): string {
		$boot   = (string) self::boot_path();
		$format = '' === $format ? self::method() : $format;
		if ( ConfigWriter::USER_INI === $format || '' === $format ) {
			return "auto_prepend_file = '" . $boot . "'";
		}
		return 'php_value auto_prepend_file "' . $boot . '"';
	}

	/**
	 * Turn extended protection on.
	 *
	 * @return true|\WP_Error
	 */
	public static function enable() {
		if ( ! self::offered() ) {
			return new \WP_Error( 'swph_extended_unavailable', __( 'Extended protection is not available on this site.', 'baltoro-secure-my-site' ) );
		}
		$other = self::other();
		if ( '' !== $other && ! self::moved() ) {
			/* translators: %s: file path. */
			return new \WP_Error( 'swph_extended_other', sprintf( __( 'Another file already runs before WordPress (%s), probably from another security plugin. Nothing was changed.', 'baltoro-secure-my-site' ), $other ) );
		}
		$method = self::method();
		if ( '' === $method ) {
			return new \WP_Error( 'swph_extended_manual', __( 'This server needs the setting added by hand. Copy the line shown into your PHP settings, or ask your host to.', 'baltoro-secure-my-site' ) );
		}
		$boot = (string) self::boot_path();
		if ( strpbrk( $boot, "\"'\r\n" ) ) {
			return new \WP_Error( 'swph_extended_path', __( 'Your site\'s folder name has a quote or line break in it, which PHP settings files can\'t hold. Add the setting by hand instead.', 'baltoro-secure-my-site' ) );
		}
		$state          = self::state();
		$state['probe'] = $state['probe'] ?? wp_generate_password( 32, false );
		unset( $state['stuck'] );
		self::save( $state );

		$files = self::write_files( (string) $state['probe'] );
		if ( is_wp_error( $files ) ) {
			return $files;
		}
		// Run the bootstrap once on its own before PHP is told to run it for
		// every request: a .user.ini change can't be undone for minutes.
		$tested = self::probe( self::boot_url() );
		if ( false === $tested ) {
			wp_delete_file( self::dir() . '/config.php' );
			return new \WP_Error( 'swph_extended_test', __( 'A test run of the firewall\'s file did not answer as expected, so nothing was changed.', 'baltoro-secure-my-site' ) );
		}
		self::$untested = null === $tested;
		$block          = self::block( $method, (string) self::boot_path() );
		$written        = ConfigWriter::write_block( $method, self::MARKER, $block );
		if ( is_wp_error( $written ) ) {
			wp_delete_file( self::dir() . '/config.php' );
			return $written;
		}
		if ( 'litespeed' === PHP_SAPI && '' !== (string) ini_get( 'user_ini.filename' ) ) {
			// OpenLiteSpeed ignores php_value in .htaccess but its PHP reads
			// .user.ini; LiteSpeed Enterprise reads both. Same file either way.
			ConfigWriter::write_block( ConfigWriter::USER_INI, self::MARKER, self::block( ConfigWriter::USER_INI, (string) self::boot_path() ) );
		}
		$state = self::state();
		// Where the line went, so it can be taken out from WP-CLI or cron,
		// where the site folder can't always be worked out.
		$state['files']  = self::files();
		$state['on']     = true;
		$state['method'] = $method;
		self::save( $state );
		return true;
	}

	/**
	 * Turn extended protection off. The data file goes first, which stops the
	 * early check at once; then the config block.
	 *
	 * @return true|\WP_Error
	 */
	public static function disable() {
		wp_delete_file( self::dir() . '/config.php' );
		$state  = self::state();
		$result = true;
		$known  = isset( $state['files'] ) && is_array( $state['files'] ) ? $state['files'] : array();
		foreach ( array( ConfigWriter::HTACCESS, ConfigWriter::USER_INI ) as $type ) {
			$path = isset( $known[ $type ] ) ? (string) $known[ $type ] : ConfigWriter::path( $type );
			// The path was saved by a web request. WP-CLI (or a host that moved
			// the site) can see the same file under another path.
			if ( null !== $path && ! is_file( $path ) ) {
				$path = ConfigWriter::path( $type );
			}
			if ( null === $path ) {
				if ( ! empty( $state['on'] ) ) {
					$result = new \WP_Error( 'swph_no_file', __( 'The settings file could not be found from here, so its line was left in place.', 'baltoro-secure-my-site' ) );
				}
				continue;
			}
			if ( ! self::has_block( $path, $type ) ) {
				continue;
			}
			$removed = ConfigWriter::delete_block( $type, self::MARKER, $path );
			if ( is_wp_error( $removed ) ) {
				$result = $removed;
			}
		}
		unset( $state['on'], $state['hash'], $state['mode'], $state['stuck'] );
		if ( is_wp_error( $result ) ) {
			// The data file is gone, so nothing runs, but PHP still loads the
			// bootstrap: it must stay until the line is removed by hand.
			$state['stuck'] = 1;
		} else {
			unset( $state['files'] );
		}
		self::save( $state );
		return $result;
	}

	/**
	 * The files that hold our block now, by type.
	 *
	 * @return array<string,string>
	 */
	public static function files(): array {
		$out = array();
		foreach ( array( ConfigWriter::HTACCESS, ConfigWriter::USER_INI ) as $type ) {
			$path = ConfigWriter::path( $type );
			if ( null !== $path && self::has_block( $path, $type ) ) {
				$out[ $type ] = $path;
			}
		}
		return $out;
	}

	/**
	 * Whether our block is in place but none of its auto_prepend_file lines
	 * is live: something commented them out.
	 */
	public static function line_disabled(): bool {
		$disabled = false;
		foreach ( self::files() as $type => $path ) {
			$found = self::block_disabled( (string) file_get_contents( $path ), $type ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
			if ( false === $found ) {
				return false;
			}
			$disabled = $disabled || true === $found;
		}
		return $disabled;
	}

	/**
	 * In one file: true when our block holds only commented-out prepend
	 * lines, false when a line is live, null when there is no such block.
	 *
	 * @param string $content File content.
	 * @param string $type    File type.
	 */
	public static function block_disabled( string $content, string $type ): ?bool {
		$start = strpos( $content, ConfigWriter::begin_marker( $type, self::MARKER ) );
		$stop  = false === $start ? false : strpos( $content, ConfigWriter::end_marker( $type, self::MARKER ), $start );
		if ( false === $stop ) {
			return null;
		}
		$block = substr( $content, (int) $start, $stop - (int) $start );
		if ( preg_match( '/^\s*(?:php_value\s+)?auto_prepend_file\b/mi', $block ) ) {
			return false;
		}
		return preg_match( '/^\s*[;#]+\s*(?:php_value\s+)?auto_prepend_file\b/mi', $block ) ? true : null;
	}

	/**
	 * Whether a file holds our block.
	 *
	 * @param string $path File.
	 * @param string $type File type.
	 */
	private static function has_block( string $path, string $type ): bool {
		return is_readable( $path ) && false !== strpos( (string) file_get_contents( $path ), ConfigWriter::begin_marker( $type, self::MARKER ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
	}

	/**
	 * Web address of the bootstrap file: it sits in the site's main folder.
	 */
	public static function boot_url(): string {
		return home_url( '/' . self::BOOT );
	}

	/**
	 * The config block.
	 *
	 * @param string $method htaccess or user-ini.
	 * @param string $boot   Bootstrap path.
	 */
	public static function block( string $method, string $boot ): string {
		$boot = str_replace( array( '"', "'", "\n", "\r" ), '', $boot );
		if ( ConfigWriter::USER_INI === $method ) {
			return "auto_prepend_file = '" . $boot . "'";
		}
		$out = '';
		foreach ( array( 'mod_php.c', 'mod_php7.c', 'mod_php5.c', 'LiteSpeed', 'lsapi_module' ) as $module ) {
			$out .= '<IfModule ' . $module . ">\nphp_value auto_prepend_file \"" . $boot . "\"\n</IfModule>\n";
		}
		return rtrim( $out );
	}

	/**
	 * The bootstrap file's content. Paths relative to the site folder are
	 * used when the plugin lives under it, so the site can move.
	 *
	 * @param string $boot_dir Folder of the bootstrap file.
	 */
	public static function bootstrap( string $boot_dir ): string {
		$early = self::relative( __DIR__ . '/Early.php', $boot_dir );
		$data  = self::relative( self::dir(), $boot_dir );
		$core  = self::relative( untrailingslashit( ABSPATH ), $boot_dir );
		return "<?php\n"
			. "// Baltoro Secure My Site: extended protection. PHP runs this file before\n"
			. "// every request, so the firewall checks visitors before WordPress loads.\n"
			. "// It does nothing once the plugin is gone. To switch it off, remove the\n"
			. "// SWPH firewall block from .htaccess or .user.ini, or delete\n"
			. "// wp-content/swph-firewall/config.php.\n"
			. "if ( ! defined( 'SWPH_FIREWALL_EARLY' ) && is_file( " . $early . ' ) ) {' . "\n"
			. "\tdefine( 'SWPH_FIREWALL_EARLY', true );\n"
			. "\tinclude_once " . $early . ";\n"
			. "\tif ( class_exists( 'SWPH\\\\Firewall\\\\Early', false ) ) {\n"
			. "\t\t\\SWPH\\Firewall\\Early::boot( " . $data . ', ' . $core . ", __DIR__ );\n"
			. "\t}\n"
			. "}\n";
	}

	/**
	 * The bootstrap file as the plugin writes it, for the malware scan: path
	 * => SHA-1. Only a file with exactly this content is ours.
	 *
	 * @return array<string,string>
	 */
	public static function trusted(): array {
		$out   = array();
		$paths = array( self::boot_path() );
		// Found from the saved settings files too: from WP-Cron the main
		// folder can't always be worked out.
		foreach ( (array) ( self::state()['files'] ?? array() ) as $file ) {
			$paths[] = dirname( (string) $file ) . '/' . self::BOOT;
		}
		foreach ( array_filter( $paths ) as $path ) {
			$out[ self::norm( (string) $path ) ] = sha1( self::bootstrap( dirname( (string) $path ) ) );
		}
		return $out;
	}

	/**
	 * A PHP expression for a path: relative to __DIR__ when under the folder.
	 *
	 * @param string $path Path.
	 * @param string $dir  Folder of the file that uses it.
	 */
	private static function relative( string $path, string $dir ): string {
		$path = self::norm( $path );
		$dir  = rtrim( self::norm( $dir ), '/' ) . '/';
		if ( rtrim( $path, '/' ) . '/' === $dir ) {
			return '__DIR__';
		}
		if ( 0 === strpos( $path, $dir ) ) {
			return "__DIR__ . '/" . addcslashes( substr( $path, strlen( $dir ) ), "'\\" ) . "'";
		}
		return "'" . addcslashes( $path, "'\\" ) . "'";
	}

	/**
	 * Write the data folder, data file and bootstrap.
	 *
	 * @param string $probe Probe token.
	 * @return true|\WP_Error
	 */
	private static function write_files( string $probe ) {
		$fail = new \WP_Error( 'swph_extended_write', __( 'The firewall\'s files could not be written, so nothing was changed. Check that WordPress can write to wp-content and to your site\'s main folder.', 'baltoro-secure-my-site' ) );
		$dir  = self::dir();
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return $fail;
		}
		self::put( $dir . '/index.php', "<?php\n// Silence is golden.\n" );
		self::put( $dir . '/.htaccess', "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n" );
		if ( ! self::sync( true, $probe ) ) {
			return $fail;
		}
		$boot = (string) self::boot_path();
		$body = self::bootstrap( dirname( $boot ) );
		if ( ! ConfigWriter::parses( $body ) ) {
			return $fail;
		}
		$current = is_file( $boot ) ? (string) file_get_contents( $boot ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		if ( null !== $current && $current !== $body && false === strpos( $current, 'Baltoro Secure My Site: extended protection' ) ) {
			// A file with this name that we didn't write. Leave it alone.
			return $fail;
		}
		if ( $current !== $body && ! self::put( $boot, $body ) ) {
			return $fail;
		}
		return true;
	}

	/**
	 * The data the early check needs.
	 *
	 * @param string $probe Probe token.
	 * @return array<string,mixed>
	 */
	public static function config( string $probe ): array {
		return array(
			'v'         => Early::VERSION,
			'mode'      => Firewall::active() ? Firewall::mode() : 'off',
			'ip_header' => (string) Settings::get( 'ip_header', '' ),
			'trusted'   => array_values( (array) Settings::get( 'trusted_proxies', array() ) ),
			'allow'     => array_values( (array) Settings::get( 'firewall_allow_ips', array() ) ),
			'rules'     => RuleSet::active(),
			'probe'     => $probe,
			'ver'       => SWPH_VERSION,
		);
	}

	/**
	 * Write the data file if anything in it changed.
	 *
	 * @param bool   $force Write even when the hash matches.
	 * @param string $probe Probe token ('' to keep the stored one).
	 */
	public static function sync( bool $force = false, string $probe = '' ): bool {
		$state = self::state();
		if ( ! $force && empty( $state['on'] ) ) {
			return true;
		}
		$probe  = '' === $probe ? (string) ( $state['probe'] ?? '' ) : $probe;
		$config = self::config( $probe );
		$json   = wp_json_encode( $config );
		if ( ! is_string( $json ) ) {
			return false;
		}
		$hash           = md5( $json );
		$config['hash'] = $hash;
		$body           = Early::GUARD . wp_json_encode( $config );
		$file           = self::dir() . '/config.php';
		// Compare with the file itself: the stored hash can be ahead of it
		// when two requests sync at once.
		$current = is_file( $file ) ? (string) file_get_contents( $file ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		if ( ! $force && $current === $body && ( $state['hash'] ?? '' ) === $hash && SWPH_VERSION === ( $state['version'] ?? '' ) ) {
			return true;
		}
		if ( ! self::put( $file, $body ) ) {
			// The file may be out of date: make the normal firewall check
			// every request until a write succeeds.
			$state['hash'] = '';
			self::save( $state );
			return false;
		}
		$state['hash']    = $hash;
		$state['mode']    = $config['mode'];
		$state['version'] = SWPH_VERSION;
		self::save( $state );
		return true;
	}

	/**
	 * The early check used an old data file: rewrite it, at most every five
	 * minutes, so a folder that can't be written isn't retried on every request.
	 */
	public static function stale(): void {
		if ( false === get_transient( 'swph_extended_retry' ) ) {
			set_transient( 'swph_extended_retry', 1, 5 * MINUTE_IN_SECONDS );
			self::$dirty = true;
		}
	}

	/**
	 * Note that settings or rules changed.
	 */
	public static function changed(): void {
		self::$dirty = true;
	}

	/**
	 * Write the data file at the end of a request that changed settings.
	 */
	public static function shutdown(): void {
		if ( self::$dirty ) {
			self::$dirty = false;
			self::sync();
		}
	}

	/**
	 * Admin and hourly upkeep: keep the data file current, move early matches
	 * into the firewall log, and in recovery mode take the block out.
	 */
	public static function upkeep(): void {
		if ( ! self::enabled() ) {
			return;
		}
		if ( Plugin::in_recovery_mode() && is_admin() ) {
			self::disable();
			return;
		}
		self::sync();
		self::import();
	}

	/**
	 * Add queued early matches to the firewall log.
	 */
	public static function import(): void {
		foreach ( Early::drain( self::dir() ) as $entry ) {
			Log::add(
				array(
					'rule'   => (string) $entry['rule'],
					'target' => (string) $entry['target'],
					'name'   => (string) ( $entry['name'] ?? '' ),
				),
				array(
					'method' => (string) ( $entry['method'] ?? '' ),
					'path'   => (string) ( $entry['path'] ?? '' ),
				),
				(string) ( $entry['ip'] ?? '' ),
				! empty( $entry['b'] ),
				(int) $entry['t']
			);
			if ( ! empty( $entry['b'] ) ) {
				/** This action is documented in src/Firewall/Firewall.php */
				do_action(
					'swph_firewall_blocked',
					array(
						'rule'   => (string) $entry['rule'],
						'target' => (string) $entry['target'],
						'name'   => (string) ( $entry['name'] ?? '' ),
					),
					(string) ( $entry['ip'] ?? '' )
				);
			}
		}
	}

	/**
	 * Ask the site whether the early check runs, with a request carrying the
	 * secret probe header. Null when the loopback request failed.
	 *
	 * @param string $url Address to ask ('' for the home page).
	 */
	public static function probe( string $url = '' ): ?bool {
		$probe = (string) ( self::state()['probe'] ?? '' );
		if ( '' === $probe ) {
			return false;
		}
		$response = wp_remote_get(
			add_query_arg( 'swph_probe', wp_generate_password( 8, false ), '' === $url ? home_url( '/' ) : $url ),
			array(
				'timeout'     => 10,
				'redirection' => 0,
				'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- Core filter.
				'headers'     => array(
					'X-SWPH-Probe'  => $probe,
					'Cache-Control' => 'no-cache',
				),
			)
		);
		if ( is_wp_error( $response ) ) {
			return null;
		}
		$matched = hash_equals( Early::probe_reply( $probe ), (string) wp_remote_retrieve_header( $response, 'x-swph-early' ) );
		// The bootstrap itself may be refused by server rules: that says
		// nothing about whether it works.
		if ( '' !== $url && ! $matched && 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}
		return $matched;
	}

	/**
	 * The Turn on / Turn off form.
	 */
	public static function handle(): void {
		\SWPH\Admin\Page::guard();
		check_admin_referer( self::ACTION );
		$on     = ! empty( $_POST['on'] );
		$result = $on ? self::enable() : self::disable();
		if ( is_wp_error( $result ) ) {
			\SWPH\Admin\Page::flash( array( 'error' => $result->get_error_message() ) );
		} elseif ( $on ) {
			$running = self::probe();
			if ( true === $running ) {
				$message = __( 'Extended protection is on. The firewall now checks visitors before WordPress loads.', 'baltoro-secure-my-site' );
			} elseif ( ConfigWriter::USER_INI === self::method() ) {
				$message = __( 'Extended protection is set up. PHP re-reads its settings every few minutes, so it starts within five minutes.', 'baltoro-secure-my-site' );
			} elseif ( 'litespeed' === PHP_SAPI ) {
				$message = __( 'Extended protection is set up. On OpenLiteSpeed, restart the web server so PHP picks it up. If the Firewall page still says Starting after that, add the line shown there to your PHP settings, or ask your host to.', 'baltoro-secure-my-site' );
			} else {
				$message = __( 'Extended protection is set up, but PHP has not picked it up yet. If the Firewall page still says Starting in a few minutes, add the line shown there to your PHP settings, or ask your host to.', 'baltoro-secure-my-site' );
			}
			if ( self::$untested ) {
				$message .= ' ' . __( 'The site could not request its own pages to test the firewall\'s file first; if the site stops loading, delete wp-content/swph-firewall/config.php.', 'baltoro-secure-my-site' );
			}
			\SWPH\Admin\Page::flash( array( 'success' => $message ) );
		} else {
			\SWPH\Admin\Page::flash( array( 'success' => __( 'Extended protection is off. The firewall still checks requests once WordPress loads.', 'baltoro-secure-my-site' ) ) );
		}
		wp_safe_redirect( \SWPH\Admin\Page::url( \SWPH\Admin\Page::FIREWALL ) . '#swph-fw-extended' );
		exit;
	}

	/**
	 * Write a file in one rename.
	 *
	 * @param string $path    Path.
	 * @param string $content Content.
	 */
	private static function put( string $path, string $content ): bool {
		// A .php name, so the web server runs (and the guard line stops) it
		// rather than showing it, even for the moment it exists.
		$tmp = dirname( $path ) . '/.swph-' . wp_generate_password( 8, false ) . '.tmp.php';
		// phpcs:disable WordPress.WP.AlternativeFunctions -- One atomic rename, like ConfigWriter.
		if ( strlen( $content ) !== file_put_contents( $tmp, $content ) ) {
			wp_delete_file( $tmp );
			return false;
		}
		chmod( $tmp, 0644 );
		if ( ! rename( $tmp, $path ) ) {
			wp_delete_file( $tmp );
			return false;
		}
		// phpcs:enable
		if ( function_exists( 'wp_opcache_invalidate' ) ) {
			wp_opcache_invalidate( $path, true );
		}
		return true;
	}

	/**
	 * Forward slashes.
	 *
	 * @param string $path Path.
	 */
	private static function norm( string $path ): string {
		return str_replace( '\\', '/', $path );
	}
}
