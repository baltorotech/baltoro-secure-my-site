<?php
/**
 * The firewall's extended protection: runs before WordPress loads.
 *
 * WordPress is not loaded when this runs, so it uses PHP's own functions.
 * phpcs:disable WordPress.WP.AlternativeFunctions
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

// No direct-access guard: this file only declares a class, and the
// bootstrap loads it before WordPress, when ABSPATH is not defined yet.

/**
 * With extended protection on, PHP runs a small bootstrap file before every
 * PHP request (auto_prepend_file), and the bootstrap calls boot(). That
 * checks requests from visitors before WordPress, other plugins or any PHP
 * file on the site gets them.
 *
 * Nothing here uses WordPress. Settings and rules come from a data file
 * (JSON behind an exit line) that the plugin writes whenever they change.
 * Requests with a login cookie or credentials are left to the normal
 * firewall, which can tell administrators apart once WordPress loads.
 *
 * It fails open: a missing or unreadable data file, or any error, lets the
 * request through untouched. Deleting the data file turns it off at once.
 */
final class Early {

	/**
	 * Data file format version.
	 */
	const VERSION = 1;

	/**
	 * First line of the data and queue files, so the web server never shows
	 * their content.
	 */
	const GUARD = "<?php exit; ?>\n";

	/**
	 * Request header with a random token, sent by the plugin's own check that
	 * the site's pages get through (SelfCheck).
	 */
	const CHECK_HEADER = 'X-SWPH-Check';

	/**
	 * Header on the block page that answers that token.
	 */
	const BLOCK_HEADER = 'X-SWPH-Blocked';

	/**
	 * Header that answers it when the firewall let the request through.
	 */
	const PASS_HEADER = 'X-SWPH-Checked';

	/**
	 * Largest queue file, in bytes. Matches past this are not recorded until
	 * the plugin empties the queue.
	 */
	const QUEUE_MAX = 65536;

	/**
	 * WordPress entry points in the core folder. Logged-in requests to these
	 * are left to the normal firewall, which runs once WordPress loads and
	 * can tell administrators apart. Every other PHP file is checked here
	 * whatever cookies the request carries, since nothing checks it later.
	 */
	const ENTRY = '#^(index|wp-login|xmlrpc|wp-cron|wp-comments-post|wp-signup|wp-activate|wp-trackback|wp-links-opml|wp-mail)\.php$|^wp-admin/(?!(install|setup-config|upgrade|load-scripts|load-styles)\.php$)((network|user)/)?[^/]+\.php$#';

	/**
	 * Check this request. Called from the bootstrap file.
	 *
	 * @param string $dir  Folder with the data file (wp-content/swph-firewall).
	 * @param string $core WordPress's folder (ABSPATH), '' if unknown.
	 * @param string $site Folder of the bootstrap file (the site's main folder).
	 */
	public static function boot( string $dir, string $core = '', string $site = '' ): void {
		if ( defined( 'SWPH_FIREWALL_EARLY_RAN' ) || 'cli' === PHP_SAPI ) {
			return;
		}
		define( 'SWPH_FIREWALL_EARLY_RAN', true );
		try {
			$config = self::read( $dir . '/config.php' );
			if ( null === $config ) {
				return;
			}
			self::probe( $config );
			if ( 'off' === $config['mode'] ) {
				return;
			}
			if ( ! defined( 'SWPH_FIREWALL_EARLY' ) ) {
				define( 'SWPH_FIREWALL_EARLY', true );
			}
			// A plugin update may be half unpacked: a missing file would be a
			// fatal error no catch can stop, so check them all first.
			foreach ( array( 'Rule', 'Snapshot', 'Engine' ) as $part ) {
				if ( ! is_file( __DIR__ . '/' . $part . '.php' ) ) {
					return;
				}
			}
			require_once __DIR__ . '/Rule.php';
			require_once __DIR__ . '/Snapshot.php';
			require_once __DIR__ . '/Engine.php';
			$script          = isset( $_SERVER['SCRIPT_FILENAME'] ) ? (string) $_SERVER['SCRIPT_FILENAME'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Compared only.
			$config['entry'] = self::entry( $script, $core, $site );
			// phpcs:ignore WordPress.Security.NonceVerification -- The firewall reads every request; it changes nothing.
			self::check( $config, Snapshot::build( $_SERVER, $_GET, $_POST, $_COOKIE, null, $_FILES ), $dir, time() );
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Decide on a request.
	 *
	 * @param array<string,mixed> $config  Data file content.
	 * @param array<string,mixed> $request Snapshot.
	 * @param string              $dir     Data folder.
	 * @param int                 $now     Unix time.
	 * @return string "skipped" (left to WordPress), "allowed", "logged" or "blocked" (after the page is sent, in tests).
	 */
	public static function check( array $config, array $request, string $dir, int $now ): string {
		// Logged-in users and API clients of WordPress itself are judged once
		// WordPress knows them. A login cookie is easy to fake, so this only
		// applies to WordPress's own entry points, where that check follows.
		if ( $request['auth'] && ! empty( $config['entry'] ) ) {
			return 'skipped';
		}
		// Tells the normal firewall which rules already ran, so it can skip
		// only when they are current.
		if ( ! defined( 'SWPH_FIREWALL_EARLY_CHECKED' ) ) {
			define( 'SWPH_FIREWALL_EARLY_CHECKED', (string) ( $config['hash'] ?? '' ) );
		}
		$ip = self::ip( $_SERVER, (string) $config['ip_header'], (array) $config['trusted'] );
		if ( '' === self::check_token() && self::ip_in( $ip, (array) $config['allow'] ) ) {
			return 'allowed';
		}
		$result = Engine::check( $request, (array) $config['rules'], true, $now );
		$block  = 'on' === $config['mode'] ? $result['block'] : null;
		$hits   = $result['log'];
		if ( null === $result['block'] ) {
			self::mark_passed();
		} elseif ( null === $block ) {
			$hits[] = $result['block'];
		}
		if ( null === $block ) {
			if ( array() !== $hits ) {
				self::queue( $dir, $hits[0], $request, $ip, false, $now );
				return 'logged';
			}
			return 'allowed';
		}
		self::queue( $dir, $block, $request, $ip, true, $now );
		if ( defined( 'SWPH_FIREWALL_EARLY_TEST' ) ) {
			return 'blocked';
		}
		self::deny( (string) $block['rule'], $now );
		return 'blocked';
	}

	/**
	 * Read the data file. Null when it is missing, unreadable or not ours.
	 *
	 * @param string $path Data file.
	 * @return array<string,mixed>|null
	 */
	public static function read( string $path ): ?array {
		if ( ! is_file( $path ) ) {
			return null;
		}
		$raw = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- WordPress is not loaded yet.
		if ( ! is_string( $raw ) || 0 !== strpos( $raw, self::GUARD ) ) {
			return null;
		}
		$data = json_decode( substr( $raw, strlen( self::GUARD ) ), true );
		if ( ! is_array( $data ) || self::VERSION !== ( $data['v'] ?? null ) || ! in_array( $data['mode'] ?? '', array( 'off', 'log', 'on' ), true ) ) {
			return null;
		}
		return $data + array(
			'hash'      => '',
			'ip_header' => '',
			'trusted'   => array(),
			'allow'     => array(),
			'rules'     => array(),
			'probe'     => '',
		);
	}

	/**
	 * Answer the plugin's check that extended protection runs: a request
	 * carrying the secret probe header gets its hash back in a header.
	 *
	 * @param array<string,mixed> $config Data file content.
	 */
	private static function probe( array $config ): void {
		$sent = isset( $_SERVER['HTTP_X_SWPH_PROBE'] ) ? (string) $_SERVER['HTTP_X_SWPH_PROBE'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Compared only.
		if ( '' !== $config['probe'] && '' !== $sent && hash_equals( (string) $config['probe'], $sent ) && ! headers_sent() ) {
			header( 'X-SWPH-Early: ' . hash( 'sha256', 'swph-early|' . $sent ) );
		}
	}

	/**
	 * The expected probe reply for a probe token.
	 *
	 * @param string $probe Token.
	 */
	public static function probe_reply( string $probe ): string {
		return hash( 'sha256', 'swph-early|' . $probe );
	}

	/**
	 * The token of a self-check request, or ''. Anyone can send one. All it
	 * does is skip the allow list, since the site's own address may be on it,
	 * and mark the answer.
	 */
	public static function check_token(): string {
		$token = isset( $_SERVER['HTTP_X_SWPH_CHECK'] ) ? (string) $_SERVER['HTTP_X_SWPH_CHECK'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Checked on the next line.
		return 1 === preg_match( '/^[A-Za-z0-9]{32}$/D', $token ) ? $token : '';
	}

	/**
	 * The answer to a self-check token.
	 *
	 * @param string $token   Token.
	 * @param bool   $blocked Whether the request was blocked.
	 */
	public static function check_reply( string $token, bool $blocked = true ): string {
		return hash( 'sha256', ( $blocked ? 'swph-blocked|' : 'swph-checked|' ) . $token );
	}

	/**
	 * Tell a self-check that the firewall found nothing to block.
	 */
	public static function mark_passed(): void {
		$token = self::check_token();
		if ( '' !== $token && ! headers_sent() ) {
			header( self::PASS_HEADER . ': ' . self::check_reply( $token, false ) );
		}
	}

	/**
	 * Record a match for the plugin to add to the firewall log. One line of
	 * JSON per match, appended under a file lock, in a capped file.
	 *
	 * @param string              $dir     Data folder.
	 * @param array<string,mixed> $hit     Rule id, target and parameter name.
	 * @param array<string,mixed> $request Snapshot.
	 * @param string              $ip      Visitor IP.
	 * @param bool                $blocked Whether the request was blocked.
	 * @param int                 $now     Unix time.
	 */
	private static function queue( string $dir, array $hit, array $request, string $ip, bool $blocked, int $now ): void {
		// Escape <, >, &, ' and " so no request text can ever form PHP code
		// or markup in the file.
		$line = json_encode(
			array(
				't'      => $now,
				'ip'     => $ip,
				'method' => (string) $request['method'],
				'path'   => substr( (string) $request['path'], 0, 300 ),
				'rule'   => (string) $hit['rule'],
				'target' => (string) $hit['target'],
				'name'   => substr( (string) $hit['name'], 0, 100 ),
				'b'      => $blocked ? 1 : 0,
			),
			JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_INVALID_UTF8_SUBSTITUTE
		);
		if ( ! is_string( $line ) ) {
			return;
		}
		$handle = @fopen( $dir . '/queue.php', 'ab' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A full disk or read-only folder must not break the site.
		if ( false === $handle ) {
			return;
		}
		// The size is read under the lock, so the guard line is always first.
		if ( flock( $handle, LOCK_EX ) ) {
			$stat = fstat( $handle );
			$size = is_array( $stat ) ? (int) $stat['size'] : self::QUEUE_MAX;
			if ( $size < self::QUEUE_MAX ) {
				@fwrite( $handle, ( 0 === $size ? self::GUARD : '' ) . $line . "\n" ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A full disk must not break the site.
			}
			flock( $handle, LOCK_UN );
		}
		fclose( $handle );
	}

	/**
	 * Read and empty the queue. Used by the plugin once WordPress runs.
	 *
	 * @param string $dir Data folder.
	 * @return array<int,array<string,mixed>>
	 */
	public static function drain( string $dir ): array {
		$file = $dir . '/queue.php';
		if ( ! is_file( $file ) ) {
			return array();
		}
		$handle = @fopen( $file, 'r+b' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Gone or unreadable: nothing to add.
		if ( false === $handle ) {
			return array();
		}
		// Read and empty it under the same lock queue() takes, so no line is
		// lost or read twice and the guard line is never missing.
		$raw = '';
		if ( flock( $handle, LOCK_EX ) ) {
			$raw = (string) stream_get_contents( $handle );
			ftruncate( $handle, 0 );
			flock( $handle, LOCK_UN );
		}
		fclose( $handle );
		$out = array();
		if ( 0 !== strpos( $raw, self::GUARD ) ) {
			return $out;
		}
		foreach ( explode( "\n", substr( $raw, strlen( self::GUARD ) ) ) as $line ) {
			$entry = json_decode( $line, true );
			if ( is_array( $entry ) && isset( $entry['t'], $entry['rule'], $entry['target'] ) ) {
				$out[] = $entry;
			}
		}
		return $out;
	}

	/**
	 * Whether a script is one of WordPress's own entry points.
	 *
	 * @param string $script The running script's path.
	 * @param string $core   WordPress's folder.
	 * @param string $site   The site's main folder.
	 */
	public static function entry( string $script, string $core, string $site ): bool {
		if ( '' === $script || '' === $core ) {
			// Can't tell: leave logged-in requests to WordPress, as before.
			return '' === $core;
		}
		// Compare both with symlinks resolved and as the server gave them
		// (a shared core can link wp-admin elsewhere). The server sets
		// SCRIPT_FILENAME; the visitor can't.
		$plain = rtrim( str_replace( '\\', '/', $script ), '/' );
		foreach ( array( self::real( $script ), $plain ) as $path ) {
			if ( '' !== $site && ( self::real( $site ) . '/index.php' === $path || rtrim( str_replace( '\\', '/', $site ), '/' ) . '/index.php' === $path ) ) {
				return true;
			}
			foreach ( array( self::real( $core ), rtrim( str_replace( '\\', '/', $core ), '/' ) ) as $base ) {
				$base .= '/';
				if ( 0 === strpos( $path, $base ) && 1 === preg_match( self::ENTRY, substr( $path, strlen( $base ) ) ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * A path with symlinks resolved, forward slashes and no trailing slash.
	 *
	 * @param string $path Path.
	 */
	private static function real( string $path ): string {
		$real = realpath( $path );
		return rtrim( str_replace( '\\', '/', false === $real ? $path : $real ), '/' );
	}

	/**
	 * The visitor's IP, trusting a forwarding header only from a trusted
	 * proxy. The same logic as SWPH\Request::ip(), without WordPress.
	 *
	 * @param array<string,mixed> $server  $_SERVER.
	 * @param string              $header  Forwarding header ('' for none).
	 * @param string[]            $trusted Trusted proxy ranges.
	 */
	public static function ip( array $server, string $header, array $trusted ): string {
		$remote = isset( $server['REMOTE_ADDR'] ) ? trim( (string) $server['REMOTE_ADDR'] ) : '';
		$remote = filter_var( $remote, FILTER_VALIDATE_IP ) ? $remote : '0.0.0.0';
		if ( '' === $header || 0 !== strpos( $header, 'HTTP_' ) || empty( $server[ $header ] ) || ! self::ip_in( $remote, $trusted ) ) {
			return $remote;
		}
		$entries = array_reverse( array_map( 'trim', explode( ',', (string) $server[ $header ] ) ) );
		foreach ( $entries as $candidate ) {
			if ( ! filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
				return $remote;
			}
			if ( ! self::ip_in( $candidate, $trusted ) ) {
				return $candidate;
			}
		}
		return $remote;
	}

	/**
	 * Whether an IP is in any of a list of addresses and CIDR ranges.
	 *
	 * @param string   $ip     IP.
	 * @param string[] $ranges Addresses and ranges.
	 */
	public static function ip_in( string $ip, array $ranges ): bool {
		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Invalid input returns false.
		if ( false === $packed ) {
			return false;
		}
		foreach ( $ranges as $range ) {
			$range = trim( (string) $range );
			$bits  = null;
			if ( false !== strpos( $range, '/' ) ) {
				list( $range, $bits ) = explode( '/', $range, 2 );
				if ( ! ctype_digit( $bits ) ) {
					continue;
				}
				$bits = (int) $bits;
			}
			$net = @inet_pton( $range ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Invalid input returns false.
			if ( false === $net || strlen( $net ) !== strlen( $packed ) ) {
				continue;
			}
			$max  = strlen( $net ) * 8;
			$bits = null === $bits ? $max : max( 0, min( $max, $bits ) );
			$full = intdiv( $bits, 8 );
			$rest = $bits % 8;
			if ( substr( $net, 0, $full ) !== substr( $packed, 0, $full ) ) {
				continue;
			}
			if ( 0 === $rest ) {
				return true;
			}
			$mask = chr( ( 0xff << ( 8 - $rest ) ) & 0xff );
			if ( ( $net[ $full ] & $mask ) === ( $packed[ $full ] & $mask ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Send the block page and stop. Plain PHP, so it works before WordPress.
	 *
	 * @param string $rule Rule id.
	 * @param int    $now  Unix time.
	 */
	public static function deny( string $rule, int $now ): void {
		if ( ! headers_sent() ) {
			http_response_code( 403 );
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );
			header( 'X-Robots-Tag: noindex' );
			$token = self::check_token();
			if ( '' !== $token ) {
				header( self::BLOCK_HEADER . ': ' . self::check_reply( $token ) . ' ' . preg_replace( '/[^a-z0-9_-]/', '', $rule ) );
			}
		}
		$ref = htmlspecialchars( $rule . ' ' . gmdate( 'Y-m-d H:i:s', $now ) . ' UTC', ENT_QUOTES, 'UTF-8' );
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $ref is escaped above; the rest is fixed text.
		echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Request blocked</title></head><body style="font-family:system-ui,sans-serif;max-width:34rem;margin:4rem auto;padding:0 1rem;line-height:1.5;color:#1d2327"><h1 style="font-size:1.4rem">This request was blocked</h1><p>The site&#8217;s firewall stopped this request because it looked like an attack. If you think this is a mistake, contact the site owner and give them this reference:</p><p><code>' . $ref . '</code></p></body></html>';
		exit;
	}
}
