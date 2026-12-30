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
	 * "wp_" and "capabilities" as MySQL compares them: a letter can carry an
	 * accent or be full width (l), and characters nobody sees can stand
	 * anywhere (x). Use with (?&wp) and (?&caps).
	 */
	const ROLE_KEY = '(?(DEFINE)(?<x>(?:[\x00-\x08\x0e-\x1f\x7f]|\xc2[\x80-\x9f\xad]|\xcc[\x80-\xbf]|\xcd[\x80-\xaf]|\xe2\x80[\x8b-\x8f\xaa-\xae]|\xe2\x81[\xa0-\xaf]|\xef\xb8[\x80-\x8f]|\xef\xbb\xbf)*+)'
		. '(?<l>[\xc3-\xca][\x80-\xbf]|\xe1[\xb4-\xbb][\x80-\xbf]|\xef\xbc[\xa1-\xba]|\xef\xbd[\x81-\x9a])'
		. '(?<wp>(?&x)(?:w|(?&l))(?&x)(?:p|(?&l))(?&x)(?:_|\xef\xbc\xbf)(?&x)(?:\d{1,10}_(?&x))?)'
		. '(?<caps>(?:c|(?&l))(?&x)(?:a|(?&l))(?&x)(?:p|(?&l))(?&x)(?:a|(?&l))(?&x)(?:b|(?&l))(?&x)(?:i|(?&l))(?&x)(?:l|(?&l))(?&x)(?:i|(?&l))(?&x)(?:t|(?&l))(?&x)(?:i|(?&l))(?&x)(?:e|(?&l))(?&x)(?:s|(?&l))(?&x)\s*))';

	/**
	 * Search boxes, where people type file and setting names.
	 */
	const NOT_SEARCH = '^(?!(?:s|q|query|keywords?|terms?|[\w-]{0,40}search[\w-]{0,40})=)';

	/**
	 * A value that is only a path ending in wp-config.php or a copy of it.
	 */
	const CONFIG_PATH = '[^\s<>"\']{0,2048}\/wp-config\.php[^\s\/<>"\']{0,20}$';

	/**
	 * WordPress options that hand over the site when a visitor can set them.
	 */
	const OPTIONS = 'default_role|users_can_register|siteurl|home|admin_email|active_plugins|wp_user_roles|template|stylesheet';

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
			// MySQL runs what is inside a comment that starts with "/*!", so the
			// other SQL rules, which drop comments, can't see it.
			'base-sqli-comment'   => array(
				'SQL injection: hidden in a comment that MySQL runs',
				self::INPUTS,
				'(?<![a-z_])(?:(?:union|sleep|benchmark|extractvalue|updatexml|load_file|information_schema)(?![a-z0-9_])|select(?![a-z0-9_]|\s*[{,:>\[]|\.[a-z])|into\s(?:out|dump)file\b)',
				array( 'urldecode', 'runcomments', 'compress' ),
				true,
			),
			// The same, read both ways: with what is in the comments, and
			// without, because the server's version decides which ones it runs.
			// The word that joins the parts may be missing, as it can be split off.
			'base-sqli-versions'  => array(
				'SQL injection: written around a comment that MySQL runs',
				self::INPUTS,
				'\bunion\s*(?:all\b|distinct\b)?[\s(]*select\b|[\'"\x60)]\s*(?:and|or|xor|\|\||&&|[-+*\/%^|&])?\s*\(?\s*(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|[\'"\x60]\s*(?:or|and|\|\||&&)\s*[\'"\x60]?(\d{1,10})[\'"\x60]?\s*=\s*[\'"\x60]?\1\b|\b\d{1,20}\s*\)?\s+(?:or|and)\s+(\d{1,10})\s*=\s*\2\b|\b(?:load_file|extractvalue|updatexml)\s*\(|\binto\s+(?:out|dump)file\b',
				array( 'urldecode', 'opencomments', 'compress' ),
			),
			'base-sqli-functions' => array(
				'SQL injection: time delays and file reads',
				array( 'query', 'cookies' ),
				'(?:[\'"\x60)]|\b(?:and|or|xor|select|if|union|where)\b)\s*\(?\s*(?:sleep|benchmark|pg_sleep)\s*\(|[,(]\s*\(?\s*(?:sleep|benchmark|pg_sleep)\(\s*\d+(?:\.\d+)?\s*[,)]|\b(?:load_file|extractvalue|updatexml)\s*\(|\bwaitfor\s+delay\b|\binto\s+(?:out|dump)file\b',
			),
			// Forms carry plain English ("if sleep (", "and benchmark (2024)"), so
			// here a quote or bracket must come first, then something that joins
			// the two in SQL: a message can hold "sleep(8)" in quotes.
			'base-sqli-form'      => array(
				'SQL injection: time delays and file reads in forms',
				array( 'body' ),
				'[\'"\x60)]\s*(?:and|or|xor|\|\||&&)\s*\(?\s*(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|[\'"\x60][-+*\/%^|&]\(?(?:sleep|benchmark|pg_sleep)\(\d|[,(]\s*\(?\s*(?:sleep|benchmark|pg_sleep)\(\s*\d+(?:\.\d+)?\s*[,)]|\b(?:load_file|extractvalue|updatexml)\s*\(|\bwaitfor\s+delay\s+\'|\binto\s+(?:out|dump)file\s+[\'"]',
			),
			// Each gap stops at the next select, from or users, so a long run of
			// them can't make the pattern slow.
			'base-sqli-schema'    => array(
				'SQL injection: reading the database layout',
				self::INPUTS,
				'\binformation_schema\b|\bmysql\.user\b|\bselect\b(?:(?!\bselect\b)[^;]){0,200}?\bfrom\b(?:(?!\bfrom\b)[^;]){0,100}?\b(?:wp_)?users\b(?:(?!\b(?:wp_)?users\b)[^;]){0,100}?\buser_pass\b',
			),
			'base-sqli-tautology' => array(
				'SQL injection: always-true conditions',
				array( 'query', 'cookies' ),
				'[\'"\x60]\s*(?:or|and|\|\||&&)\s*[\'"\x60]?(\d{1,10})[\'"\x60]?\s*=\s*[\'"\x60]?\1\b|^\s*-?\d+\s*\)?\s+(?:or|and)\s+(\d{1,10})\s*=\s*\2\b',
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
			// WordPress itself. The meta key that holds a user's roles also
			// matches with accents, which the database treats as plain letters.
			'base-wp-roles'       => array(
				'Changing a user\'s role through a form',
				array( 'pairs' ),
				self::ROLE_KEY . '(?:^(?:[^=]{0,200}\[)?(?&wp)(?&caps)[\]\[=]|^[^=]{0,200}(?&caps)\]?\[(?:administrator|manage_options|editor|shop_manager)\])',
				array( 'urldecode' ),
			),
			'base-wp-meta-key'    => array(
				'Naming the setting that holds a user\'s role',
				array( 'pairs' ),
				self::ROLE_KEY . self::NOT_SEARCH . '[^=]{1,200}=\s*(?&wp)(?&caps)$',
				array( 'urldecode' ),
				true,
			),
			'base-wp-admin-role'  => array(
				'Asking for the administrator role in a form',
				array( 'pairs' ),
				'^(?:[^=]{0,200}[\[_-])?(?:user)?roles?(?:\]|\[[^\]=]{0,20}\]){0,3}=[^a-z]{0,20}(?-i:administrator)[^a-z]{0,20}$',
				array(),
				true,
			),
			'base-wp-options'     => array(
				'Changing risky WordPress settings through a form',
				array( 'pairs' ),
				'^(?:[^=]{0,200}[\[_])?(?:default_role\]?=(?:administrator|editor|shop_manager)|users_can_register\]?=(?:1|true|on|yes))$|^(?:[^=]{0,200}[\[_])?(?:option|setting)s?(?:_?(?:name|key|id))?(?:\]|\[\d{0,5}\]){0,3}=(?:' . self::OPTIONS . ')$|^(?:[^=]{0,200}[\[_])?(?:option|setting)s?\]?\[(?:' . self::OPTIONS . ')\]=.',
				array(),
				true,
			),
			'base-php-object'     => array(
				'PHP objects in a form, link or cookie',
				self::INPUTS,
				'(?-i)(?:^|[\s;{:"\'=&|])[OC]:\+?\d{1,10}:\\\\{0,8}"[^"\\\\]{1,200}\\\\{0,8}":\+?\d{1,10}:\{',
				array( 'urldecode', 'base64' ),
				true,
			),
			'base-php-form'       => array(
				'Code injection: PHP code in a form',
				array( 'body' ),
				'<\?(?:php\b|=[\x09-\x0d\x20-\x7e]{6})',
				array( 'urldecode', 'base64' ),
				true,
			),
			'base-config-path'    => array(
				'Reading wp-config.php by its path',
				array( 'pairs' ),
				self::NOT_SEARCH . '[^=]{1,200}=(?!\s*https?:)' . self::CONFIG_PATH,
				array( 'urldecode', 'slashes' ),
				false,
				'block',
				array( 'GET', 'HEAD' ),
			),
			'base-config-form'    => array(
				'Reading wp-config.php by its path, in a form',
				array( 'pairs' ),
				self::NOT_SEARCH . '[^=]{1,200}=(?!\s*https?:)' . self::CONFIG_PATH,
				array( 'urldecode', 'slashes' ),
				true,
			),
			'base-config-name'    => array(
				'Reading wp-config.php by its name',
				array( 'pairs' ),
				self::NOT_SEARCH . '.{1,200}=\s*wp-config(?:\.php)?$',
				array( 'urldecode' ),
				true,
			),
			'base-cloud-metadata' => array(
				'Reaching the server\'s private cloud address',
				self::INPUTS,
				'^\s*(?:https?:)?\/\/(?:[^\/?#\s]{0,100}@)?(?:169\.254\.(?:169\.254|170\.2)|2852039166|0xa9fea9fe|\[?fd00:ec2::254\]?|metadata\.google\.internal)\.?(?:[:\/?#]|$)',
				array( 'urldecode' ),
			),
			'base-upgrade-folder' => array(
				'Running files from the WordPress upgrade folder',
				array( 'path' ),
				'\/wp-content\/upgrade(?:-temp-backup)?\/.{0,1000}\.(?:php\d?|phtml|phar)(?:\/|$)',
				array( 'slashes' ),
			),
			// Uploads. The name decides whether a server runs a file, so names
			// are blocked. What is inside only gets logged.
			'base-upload-code'    => array(
				'Uploading a file the server could run',
				array( 'files' ),
				'\.(?:php\d{0,2}|phtml?|pht|phar)(?:[.\s]*|[:;%\/\x00].*)$|\.(?:aspx?|jspx?|cgi)[.\s]*$|(?:^|[\\\\\/])\.(?:htaccess|user\.ini)[.\s]*$',
				array( 'urldecode' ),
			),
			// Some servers run "x.php.jpg", but so are screenshots of files named.
			'base-upload-double'  => array(
				'Uploading a file with a hidden PHP ending',
				array( 'files' ),
				'\.(?:php\d{0,2}|phtml?|pht|phar)\.',
				array( 'urldecode' ),
				true,
			),
			'base-upload-rename'  => array(
				'Naming an upload so the server could run it',
				array( 'pairs' ),
				'^(?:[^=]{0,200}[\[_-])?(?:qq)?(?:file_?)?name\]?=[^\s<>]{0,300}\.(?:php\d?|phtml|pht|phar)[.\s]*$',
				array( 'urldecode' ),
				true,
			),
			'base-upload-hidden'  => array(
				'PHP code hidden inside an uploaded file',
				array( 'filedata' ),
				'<\?php\s',
				array(),
				false,
				'log',
			),
			// Padding that would push an attack past the part of a request the
			// firewall reads. Visitors have no normal reason to send this much.
			'base-limits'         => array(
				'Oversized requests that hide their contents',
				array( 'limits' ),
				'^(?:size|values)$',
				array(),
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
				'\/(?:wp-config\.php(?:\.|~|-|_)[a-z0-9]{0,10}|\.env(?:\.[a-z]{1,10})?|\.(?:git|svn)(?:\/.*)?|\.ds_store|phpinfo\.php|(?:c\x399|r\x357|ws\x6f|alf\x61|b37\x34k|indo\x78ploit)\w{0,10}\.php|adminer[\w.-]{0,20}\.php|xmlrpc\.php\.\w+)$',
				array(),
			),
		);

		$out = array();
		foreach ( $rules as $id => $rule ) {
			$out[] = array(
				'id'    => $id,
				'title' => $rule[0],
				'watch' => $rule[4] ?? false,
				'body'  => array(
					'action'     => $rule[5] ?? 'block',
					'users'      => 'anon',
					'where'      => array( 'methods' => $rule[6] ?? array() ),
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
	 * Built-in rules that could match an unusual but honest form. They only
	 * log for their first Rule::LOG_DAYS on each site, then block.
	 *
	 * @return string[]
	 */
	public static function watched(): array {
		static $out = null;
		if ( null === $out ) {
			$out = array_column(
				array_filter(
					array_column( self::all(), null, 'id' ),
					static function ( array $rule ): bool {
						return ! empty( $rule['watch'] );
					}
				),
				'id'
			);
		}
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
