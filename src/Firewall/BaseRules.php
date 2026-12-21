<?php
/**
 * The firewall rules built into the plugin.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

// No direct-access guard: this file only declares a class, and extended
// protection loads it before WordPress, when ABSPATH is not defined yet.

/**
 * Base rules in the spirit of the 8G firewall: they stop the common
 * injection, traversal and scanner requests and need no outside service.
 *
 * They look at visitors who are not logged in and at accounts that can't
 * write posts, such as subscribers and shop customers (users "anon"), so
 * an attacker can't skip them by registering. Editors writing about SQL or
 * pasting embed code are never blocked, and administrators are never
 * checked at all. Patterns are written without nested repeats, so they
 * can't backtrack for long.
 *
 * Needs no WordPress functions. Titles are translated where they are shown.
 */
final class BaseRules {

	/**
	 * Where injection rules look, and how values are cleaned first.
	 */
	const INPUTS     = array( 'query', 'body', 'cookies' );
	const TRANSFORMS = array( 'urldecode', 'nocomments', 'compress' );

	/**
	 * Every base rule, as envelopes for Rule::compile().
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public static function all(): array {
		$rules = array(
			// SQL injection.
			'base-sqli-union'     => array(
				'SQL injection: UNION SELECT',
				self::INPUTS,
				'\bunion(?:\s|\+|\()+(?:all(?:\s|\+|\()+|distinct(?:\s|\+|\()+)?\(?\s*select(?:\s|\+|\()+(?:\d|null\b|@@|\*|0x|(?:group_)?concat|char\s*\(|[\'"\x60]|[\w.]{1,64}\s*,|[\w.]{1,64}\s+from\b|from\b)',
			),
			'base-sqli-functions' => array(
				'SQL injection: time delays and file reads',
				array( 'query', 'cookies' ),
				'(?:[\'"\x60)]|\b(?:and|or|xor|select|if|union|where)\b)\s*\(?\s*(?:sleep|benchmark|pg_sleep)\s*\(|\b(?:load_file|extractvalue|updatexml)\s*\(|\bwaitfor\s+delay\b|\binto\s+(?:out|dump)file\b',
			),
			// Forms carry plain English ("if sleep (", "and benchmark (2024)"), so
			// here a quote or bracket must come first.
			'base-sqli-form'      => array(
				'SQL injection: time delays and file reads in forms',
				array( 'body' ),
				'[\'"\x60)]\s*(?:and|or|xor|\|\||&&)?\s*\(?\s*(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|\b(?:load_file|extractvalue|updatexml)\s*\(|\bwaitfor\s+delay\s+\'|\binto\s+(?:out|dump)file\s+[\'"]',
			),
			'base-sqli-schema'    => array(
				'SQL injection: reading the database layout',
				self::INPUTS,
				'\binformation_schema\b|\bmysql\.user\b|\bselect\b[^;]{0,200}\bfrom\b[^;]{0,100}\b(?:wp_)?users\b[^;]{0,100}\buser_pass\b',
			),
			'base-sqli-tautology' => array(
				'SQL injection: always-true conditions',
				array( 'query', 'cookies' ),
				'[\'"\x60]\s*(?:or|and|\|\||&&)\s*[\'"\x60]?(\d{1,10})[\'"\x60]?\s*=\s*[\'"\x60]?\1\b',
			),
			// Cross-site scripting.
			'base-xss-tags'       => array(
				'Cross-site scripting: script tags and event handlers',
				array( 'query', 'cookies', 'referer' ),
				'<\s*/?\s*(?:script|iframe|object|embed|svg|math|base|meta)\b|\bon(?:error|load|mouseover|focus|blur|click|toggle|animationstart|pointerover|begin)\s*=|javascript\s*:|vbscript\s*:|\bsrcdoc\s*=',
				array( 'urldecode', 'entities', 'compress' ),
			),
			'base-xss-body'       => array(
				'Cross-site scripting: script tags in forms',
				array( 'body' ),
				'<\s*script\b[^>]*>|\bon(?:error|load|mouseover|focus|toggle|animationstart|pointerover)\s*=\s*["\']?[^"\'\s>]{0,40}(?:\(|\x60)|javascript\s*:\s*[a-z_$][\w$.]*\s*\(',
				array( 'urldecode', 'entities', 'compress' ),
			),
			// Files, wrappers and code.
			'base-traversal'      => array(
				'Path traversal: reaching files outside the site',
				array( 'query', 'body', 'cookies', 'path' ),
				'(?:\.\.[\\\\/]){2,}|(?:^|[\\\\/=])\.\.[\\\\/][^\s]{0,100}(?:wp-config|\.env|passwd|\.htaccess)|\/etc\/(?:passwd|shadow|hosts)\b|\bproc\/self\/environ\b|[a-z]:\\\\windows\\\\(?:system32|win\.ini)',
				array( 'urldecode' ),
			),
			'base-wrappers'       => array(
				'File inclusion: PHP stream wrappers',
				self::INPUTS,
				'\b(?:php|phar|zip|expect|glob|data|ogg|rar|zlib|compress\.zlib|compress\.bzip2)\s*:\/\/',
				array( 'urldecode', 'compress' ),
			),
			'base-php-code'       => array(
				'Code injection: PHP code in a link or cookie',
				array( 'query', 'cookies', 'ua', 'referer' ),
				'<\?(?:php|=)|\b(?:eval|assert|base64_decode|gzinflate|str_rot13|system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec|create_function|call_user_func(?:_array)?)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\s*\[',
				array( 'urldecode', 'compress' ),
			),
			'base-shellshock'     => array(
				'Shellshock and template injection',
				array( 'query', 'cookies', 'ua', 'referer' ),
				'\(\s*\)\s*\{\s*:\s*;\s*\}\s*;|\$\{\s*jndi\s*:|\$\{[^\n]{0,100}?\$\{\s*(?:lower|upper|env|sys|date|main|::-)[^}]{0,30}\}',
				array( 'urldecode' ),
			),
			'base-null-crlf'      => array(
				'Null bytes and header injection',
				array( 'query', 'cookies', 'path' ),
				'\x00|%00|[\r\n]\s*(?:set-cookie|location|content-type)\s*:',
				array( 'urldecode' ),
			),
			// Scanners and probes.
			'base-scanners'       => array(
				'Known attack tools',
				array( 'ua' ),
				'\b(?:sqlmap|nikto|acunetix|netsparker|nessus|openvas|masscan|zgrab|nmap\s+scripting|dirbuster|gobuster|wfuzz|ffuf|havij|w3af|jorgee|fimap|nuclei|zmeu|morfeus|wpscan|whatweb)\b',
				array(),
			),
			'base-probe-files'    => array(
				'Probes for config, backup and shell files',
				array( 'path' ),
				'\/(?:wp-config\.php(?:\.|~|-|_)[a-z0-9]{0,10}|\.env(?:\.[a-z]{1,10})?|\.git\/|\.svn\/|\.ds_store|phpinfo\.php|(?:c\x399|r\x357|ws\x6f|alf\x61|b37\x34k|indo\x78ploit)\w{0,10}\.php|adminer[\w.-]{0,20}\.php|xmlrpc\.php\.\w+)$',
				array(),
			),
		);

		$out = array();
		foreach ( $rules as $id => $rule ) {
			$out[] = array(
				'id'    => $id,
				'title' => $rule[0],
				'body'  => array(
					'action'     => 'block',
					'users'      => 'anon',
					'targets'    => $rule[1],
					'pattern'    => $rule[2],
					'flags'      => 'i',
					'transforms' => $rule[3] ?? self::TRANSFORMS,
				),
			);
		}

		// Debugging methods that sites never need.
		$out[] = array(
			'id'    => 'base-methods',
			'title' => 'Request methods used only for probing (TRACE, TRACK, DEBUG)',
			'body'  => array(
				'action' => 'block',
				'users'  => 'anon',
				'where'  => array( 'methods' => array( 'TRACE', 'TRACK', 'DEBUG' ) ),
			),
		);
		return $out;
	}

	/**
	 * Every base rule, compiled.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public static function compiled(): array {
		static $compiled = null;
		if ( null === $compiled ) {
			$compiled = array_values( array_filter( array_map( array( Rule::class, 'compile' ), self::all(), array_fill( 0, count( self::all() ), 'base' ) ) ) );
		}
		return $compiled;
	}
}
