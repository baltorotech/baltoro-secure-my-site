<?php
/**
 * The .htaccess rules: no PHP in uploads, wp-content/upgrade or wp-includes, protected files, no
 * folder listings, and no exposed backups, logs, .git or .env.
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

use SWPH\ConfigWriter;

defined( 'ABSPATH' ) || exit;

/**
 * Builds one marked block from the chosen rules and writes it with the safe
 * writer, which keeps the WordPress block untouched, checks the site still loads
 * and puts the old file back if it doesn't. The file itself is the record of
 * what is on, so rules added or removed by hand show up correctly.
 */
final class Htaccess {

	/**
	 * Marker for our block.
	 */
	const MARKER = 'hardening';

	/**
	 * Rule IDs in the order they are written.
	 */
	const RULES = array( 'uploads_php', 'upgrade_php', 'includes_php', 'sensitive_files', 'no_listing', 'exposed_files' );

	/**
	 * File types PHP runs as on common hosts.
	 */
	const PHP_TYPES = 'php[0-9]?|phtml|phar|pht|phps';

	/**
	 * File names that are never served (regex alternatives).
	 */
	const SENSITIVE = 'wp-config\\.php|wp-config-sample\\.php|\\.htaccess|\\.htpasswd|readme\\.html|license\\.txt|php\\.ini|\\.user\\.ini|debug\\.log|error_log';

	/**
	 * Endings of backups, dumps and logs that are never served (regex alternatives).
	 */
	const EXPOSED = '\\.(sql|sql\\.gz|sql\\.zip|bak|backup|old|orig|save|swp|swo|log|dist)|~';

	/**
	 * Human labels for each rule.
	 *
	 * @return array<string,string>
	 */
	public static function labels(): array {
		return array(
			'uploads_php'     => __( 'Block PHP files in the uploads folder', 'baltoro-secure-my-site' ),
			'upgrade_php'     => __( 'Block PHP files in wp-content/upgrade, where updates are unpacked', 'baltoro-secure-my-site' ),
			'includes_php'    => __( 'Block direct access to PHP files in wp-includes', 'baltoro-secure-my-site' ),
			'sensitive_files' => __( 'Protect wp-config.php, .htaccess, readme.html, license.txt and install.php', 'baltoro-secure-my-site' ),
			'no_listing'      => __( 'Turn off folder listings', 'baltoro-secure-my-site' ),
			'exposed_files'   => __( 'Block backups, logs, database dumps, .git and .env files', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Path of a folder relative to the .htaccess folder, with a trailing slash, or
	 * null if it is outside it.
	 *
	 * @param string $dir  Folder.
	 * @param string $base Folder that holds .htaccess.
	 */
	public static function relative( string $dir, string $base ): ?string {
		$dir  = trailingslashit( wp_normalize_path( $dir ) );
		$base = trailingslashit( wp_normalize_path( $base ) );
		// A line break in a folder name would start a new .htaccess line.
		if ( 0 !== strpos( $dir, $base ) || preg_match( '/[\x00-\x1f\x7f]/', $dir ) ) {
			return null;
		}
		return substr( $dir, strlen( $base ) );
	}

	/**
	 * Regex-escape a relative folder for a RewriteRule pattern.
	 *
	 * @param string $rel Relative folder with a trailing slash.
	 */
	private static function pattern( string $rel ): string {
		return preg_replace( '/[^A-Za-z0-9_\/-]/', '\\\\$0', $rel );
	}

	/**
	 * A rule that refuses PHP files anywhere under a folder.
	 *
	 * @param string|null $folder Folder relative to .htaccess, with a trailing slash.
	 */
	private static function no_php( ?string $folder ): string {
		if ( null === $folder || '' === $folder ) {
			return '';
		}
		return "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule ^" . self::pattern( $folder ) . '.*\.(?:' . self::PHP_TYPES . ')(?:/|$) - [NC,F,L]' . "\n</IfModule>";
	}

	/**
	 * The rules text for one rule.
	 *
	 * @param string      $rule     Rule ID.
	 * @param string|null $uploads  Uploads folder relative to .htaccess, if inside it.
	 * @param string|null $includes WordPress folder relative to .htaccess, if inside it.
	 * @param bool        $network  Whether this is a multisite network.
	 * @param string|null $upgrade  The wp-content/upgrade folder relative to .htaccess, if inside it.
	 */
	public static function rule( string $rule, ?string $uploads, ?string $includes, bool $network = false, ?string $upgrade = null ): string {
		$deny = "<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n\tOrder allow,deny\n\tDeny from all\n</IfModule>";
		switch ( $rule ) {
			case 'uploads_php':
				return self::no_php( $uploads );
			case 'upgrade_php':
				// WordPress unpacks updates here and loads them from PHP, never over
				// the web. wp-admin/upgrade.php is another path and stays open.
				return self::no_php( $upgrade );
			case 'includes_php':
				// Multisite networks set up before WordPress 3.5 serve files through wp-includes/ms-files.php.
				if ( null === $includes || $network ) {
					return '';
				}
				$base = self::pattern( $includes );
				return "<IfModule mod_rewrite.c>\nRewriteEngine On\n"
					. 'RewriteRule ^' . $base . "wp-admin/includes/ - [F,L]\n"
					. 'RewriteRule !^' . $base . "wp-includes/ - [S=3]\n"
					. 'RewriteRule ^' . $base . "wp-includes/[^/]+\\.php$ - [F,L]\n"
					. 'RewriteRule ^' . $base . "wp-includes/js/tinymce/langs/.+\\.php - [F,L]\n"
					. 'RewriteRule ^' . $base . "wp-includes/theme-compat/ - [F,L]\n</IfModule>";
			case 'sensitive_files':
				$install = null === $includes ? '' : 'RewriteRule ^' . self::pattern( $includes ) . "wp-admin/install\\.php$ - [NC,F,L]\n";
				// FilesMatch for Apache, and the same as a rewrite rule, which is all
				// OpenLiteSpeed reads from .htaccess.
				return '<FilesMatch "^(?i:' . self::SENSITIVE . ")$\">\n" . $deny . "\n</FilesMatch>\n"
					. "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule (^|/)(?:" . self::SENSITIVE . ")$ - [NC,F,L]\n" . $install . '</IfModule>';
			case 'no_listing':
				return 'Options -Indexes';
			case 'exposed_files':
				return '<FilesMatch "(?i:' . self::EXPOSED . ")$\">\n" . $deny . "\n</FilesMatch>\n"
					. "<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule (^|/)\\.(?!well-known(/|$)) - [F,L]\nRewriteRule (^|/)(composer\\.(json|lock)|package(-lock)?\\.json|wp-cli\\.yml)$ - [NC,F,L]\nRewriteRule (?:" . self::EXPOSED . ")$ - [NC,F,L]\n</IfModule>";
		}
		return '';
	}

	/**
	 * Build the whole block for a set of rules.
	 *
	 * @param string[] $rules Rule IDs.
	 * @return string Empty if no rule applies.
	 */
	public static function block( array $rules ): string {
		$base     = self::base_dir();
		$uploads  = null;
		$includes = null;
		$upgrade  = null;
		if ( null !== $base ) {
			$upload_dir = wp_upload_dir( null, false );
			$uploads    = empty( $upload_dir['basedir'] ) ? null : self::relative( (string) $upload_dir['basedir'], $base );
			$includes   = self::relative( ABSPATH, $base );
			$upgrade    = self::relative( WP_CONTENT_DIR . '/upgrade', $base );
		}
		$parts = array();
		foreach ( self::RULES as $rule ) {
			if ( in_array( $rule, $rules, true ) ) {
				$text = self::rule( $rule, $uploads, $includes, is_multisite(), $upgrade );
				if ( '' !== $text ) {
					$parts[] = '# ' . $rule . "\n" . $text;
				}
			}
		}
		return implode( "\n", $parts );
	}

	/**
	 * Folder that holds the main .htaccess, or null.
	 */
	public static function base_dir(): ?string {
		$path = ConfigWriter::path( ConfigWriter::HTACCESS );
		return null === $path ? null : dirname( $path );
	}

	/**
	 * Rules currently in our block in .htaccess.
	 *
	 * @return string[]
	 */
	public static function active(): array {
		$content = self::read();
		if ( '' === $content ) {
			return array();
		}
		return self::parse( $content );
	}

	/**
	 * Rule IDs inside our block in some .htaccess content.
	 *
	 * @param string $content File content.
	 * @return string[]
	 */
	public static function parse( string $content ): array {
		$begin = ConfigWriter::begin_marker( ConfigWriter::HTACCESS, self::MARKER );
		$end   = ConfigWriter::end_marker( ConfigWriter::HTACCESS, self::MARKER );
		$start = strpos( $content, $begin . "\n" );
		$stop  = false === $start ? false : strpos( $content, "\n" . $end, $start );
		if ( false === $start || false === $stop ) {
			return array();
		}
		$inside = substr( $content, $start, $stop - $start );
		$found  = array();
		foreach ( self::RULES as $rule ) {
			if ( preg_match( '/^# ' . preg_quote( $rule, '/' ) . '$/m', $inside ) ) {
				$found[] = $rule;
			}
		}
		return $found;
	}

	/**
	 * Current .htaccess content, or an empty string.
	 */
	private static function read(): string {
		$path = ConfigWriter::path( ConfigWriter::HTACCESS );
		if ( null === $path || ! is_readable( $path ) ) {
			return '';
		}
		return (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
	}

	/**
	 * Turn rules on or off and rewrite the block.
	 *
	 * @param string[] $rules Rule IDs that should be on afterwards.
	 * @return true|\WP_Error
	 */
	public static function apply( array $rules ) {
		$rules = array_values( array_intersect( self::RULES, $rules ) );
		$block = self::block( $rules );
		if ( '' === $block ) {
			if ( array() === self::active() ) {
				return true;
			}
			return ConfigWriter::delete_block( ConfigWriter::HTACCESS, self::MARKER );
		}
		return ConfigWriter::write_block( ConfigWriter::HTACCESS, self::MARKER, $block );
	}

	/**
	 * Add one rule to those already on.
	 *
	 * @param string $rule Rule ID.
	 * @return true|\WP_Error
	 */
	public static function enable( string $rule ) {
		return self::apply( array_merge( self::active(), array( $rule ) ) );
	}

	/**
	 * Whether the server is LiteSpeed. OpenLiteSpeed only reads .htaccess when it
	 * starts, so changes there need a restart before they apply.
	 */
	public static function litespeed(): bool {
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '';
		return false !== stripos( $software, 'litespeed' );
	}

	/**
	 * Note shown next to the rules on LiteSpeed servers.
	 */
	public static function restart_note(): string {
		return __( 'On OpenLiteSpeed, changes to these rules apply after the web server restarts. Restart it, or ask your host to. If the site doesn\'t load after the restart, delete the lines between "BEGIN SWPH hardening" and "END SWPH hardening" in .htaccess. LiteSpeed Enterprise applies changes straight away.', 'baltoro-secure-my-site' );
	}

	/**
	 * Whether rules can be checked and written on this server.
	 */
	public static function available(): bool {
		return ConfigWriter::supports_htaccess() && null !== ConfigWriter::path( ConfigWriter::HTACCESS );
	}

	/**
	 * Rough nginx equivalents, shown for servers that ignore .htaccess.
	 */
	public static function nginx(): string {
		$upload_dir = wp_upload_dir( null, false );
		$home       = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$uploads    = wp_parse_url( (string) $upload_dir['baseurl'], PHP_URL_PATH );
		$home       = is_string( $home ) ? $home : '/';
		$uploads    = is_string( $uploads ) ? trailingslashit( $uploads ) : '/wp-content/uploads/';
		$upgrade    = wp_parse_url( content_url( 'upgrade/' ), PHP_URL_PATH );
		$upgrade    = is_string( $upgrade ) ? $upgrade : '/wp-content/upgrade/';
		return "location ~* ^{$uploads}.*\\.(?:" . self::PHP_TYPES . ")$ { deny all; }\n"
			. "location ~* ^{$upgrade}.*\\.(?:" . self::PHP_TYPES . ")(?:/|$) { deny all; }\n"
			. "location ~* ^{$home}wp-includes/[^/]+\\.php$ { deny all; }\n"
			. "location ~* /(?:wp-config\\.php|readme\\.html|license\\.txt|debug\\.log)$ { deny all; }\n"
			. "location ~* \\.(?:sql|bak|backup|old|orig|swp|log)$ { deny all; }\n"
			. "location ~ /\\.(?!well-known) { deny all; }\n"
			. 'autoindex off;';
	}
}
