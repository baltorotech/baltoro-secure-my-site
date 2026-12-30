<?php
/**
 * Every check in the security score.
 *
 * @package SWPH
 */

namespace SWPH\Score;

use SWPH\Firewall\Firewall;
use SWPH\Hardening\Accounts;
use SWPH\Hardening\AutoUpdates;
use SWPH\Login\LeakedPasswords;
use SWPH\Malware\Scan;
use SWPH\Hardening\Config;
use SWPH\Hardening\Exposure;
use SWPH\Hardening\Htaccess;
use SWPH\Hardening\LoginUrl;
use SWPH\Playground;
use SWPH\Scan\Admins;
use SWPH\Scan\CoreFiles;
use SWPH\Scan\MustUse;
use SWPH\Settings;
use SWPH\TwoFactor\Account;
use SWPH\Vulns\Monitor;

defined( 'ABSPATH' ) || exit;

/**
 * Checks look at what is really in effect on the site, not only at our own
 * settings, so a constant in wp-config.php or a rule added by hand counts too.
 * Obscurity measures are listed but never add points.
 */
final class Checks {

	const PASS = 'pass';
	const WARN = 'warn';
	const FAIL = 'fail';
	const INFO = 'info';

	/**
	 * Build one check.
	 *
	 * @param string      $group  Group ID.
	 * @param string      $title  The safe state, such as "The file editor is off". Add when_open() for the problem.
	 * @param string      $status Status.
	 * @param int         $weight Points.
	 * @param string      $detail What we found.
	 * @param string|null $fix    One-click fix ID.
	 * @param string      $help   How to fix it by hand.
	 * @param array       $link   Optional page where the user fixes it: array( 'url' => ..., 'label' => ... ).
	 */
	public static function make( string $group, string $title, string $status, int $weight, string $detail = '', ?string $fix = null, string $help = '', array $link = array() ): array {
		return array(
			'group'  => $group,
			'title'  => $title,
			'status' => $status,
			'weight' => $weight,
			'detail' => $detail,
			'fix'    => self::PASS === $status ? null : $fix,
			'help'   => self::PASS === $status ? '' : $help,
			'link'   => self::PASS === $status || ! isset( $link['url'], $link['label'] ) ? array() : $link,
		);
	}

	/**
	 * Name the problem in the title of a check that needs work. The usual title
	 * names the safe state, which next to a failing check reads as if all is well.
	 *
	 * @param string $problem Title to use unless the check passed.
	 * @param array  $check   Check from make().
	 */
	public static function when_open( string $problem, array $check ): array {
		if ( in_array( $check['status'], array( self::FAIL, self::WARN ), true ) ) {
			$check['title'] = $problem;
		}
		return $check;
	}

	/**
	 * Tag a check with the help topic that explains it on baltorotech.com.
	 *
	 * @param string $topic Topic slug, see Admin\Help.
	 * @param array  $check Check from make().
	 */
	public static function about( string $topic, array $check ): array {
		$check['topic'] = $topic;
		return $check;
	}

	/**
	 * A link for make()'s $link argument.
	 *
	 * @param string $url   Address.
	 * @param string $label Button text.
	 * @return array{url:string,label:string}
	 */
	public static function link( string $url, string $label ): array {
		return array(
			'url'   => $url,
			'label' => $label,
		);
	}

	/**
	 * Group labels, in display order.
	 *
	 * @return array<string,string>
	 */
	public static function groups(): array {
		return array(
			'login'   => __( 'Logins and accounts', 'baltoro-secure-my-site' ),
			'exposed' => __( 'What the site gives away', 'baltoro-secure-my-site' ),
			'config'  => __( 'WordPress settings and files', 'baltoro-secure-my-site' ),
			'server'  => __( 'Server rules and headers', 'baltoro-secure-my-site' ),
			'watch'   => __( 'Signs of tampering', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Run every check.
	 *
	 * @return array[]
	 */
	public static function all(): array {
		$checks = array_merge( self::login(), self::exposed(), self::config(), array( self::updates() ), self::server(), self::watch() );
		/**
		 * Filters the security score checks.
		 *
		 * @param array[] $checks Checks built with Checks::make().
		 */
		return (array) apply_filters( 'swph_score_checks', $checks );
	}

	/**
	 * Login and account checks.
	 *
	 * @return array[]
	 */
	private static function login(): array {
		$out   = array();
		$out[] = Settings::module_enabled( 'login' )
			? self::about( 'limit-login-attempts', self::make( 'login', __( 'Failed logins are limited', 'baltoro-secure-my-site' ), self::PASS, 10 ) )
			: self::about( 'limit-login-attempts', self::make( 'login', __( 'Failed logins are not limited', 'baltoro-secure-my-site' ), self::FAIL, 10, __( 'Login protection is switched off in wp-config.php.', 'baltoro-secure-my-site' ), null, __( 'Remove SWPH_DISABLE_LOGIN from wp-config.php.', 'baltoro-secure-my-site' ) ) );

		$required = Settings::module_enabled( 'twofa' ) && in_array( 'administrator', (array) Settings::get( 'twofa_roles', array() ), true );
		$out[]    = self::about( 'two-factor-authentication', self::when_open( __( 'Administrators can log in without two-factor login', 'baltoro-secure-my-site' ), self::make( 'login', __( 'Administrators must use two-factor login', 'baltoro-secure-my-site' ), $required ? self::PASS : self::FAIL, 10, '', null, __( 'Two-factor login is switched off for administrators, by a setting or by SWPH_DISABLE_TWOFA in wp-config.php.', 'baltoro-secure-my-site' ) ) ) );

		$me = get_current_user_id();
		if ( $me && Settings::module_enabled( 'twofa' ) ) {
			$enrolled = Account::enrolled( $me );
			$out[]    = self::about( 'two-factor-authentication', self::when_open( __( 'Your account has no authenticator app', 'baltoro-secure-my-site' ), self::make( 'login', __( 'Your account uses an authenticator app', 'baltoro-secure-my-site' ), $enrolled ? self::PASS : self::WARN, 5, $enrolled ? '' : __( 'You get codes by email until you set up an app.', 'baltoro-secure-my-site' ), null, __( 'Open your profile and set up an authenticator app under Two-factor login.', 'baltoro-secure-my-site' ), self::link( self_admin_url( 'profile.php#swph-2fa' ), __( 'Set up the app', 'baltoro-secure-my-site' ) ) ) ) );
		}

		if ( ! is_multisite() && class_exists( 'SWPH_Gate_Enforcer', false ) ) {
			$armed = \SWPH_Gate_Enforcer::armed();
			$out[] = self::about( 'new-admin-approval', self::when_open( __( 'New admins don\'t need your approval', 'baltoro-secure-my-site' ), self::make( 'login', __( 'New admins need your approval', 'baltoro-secure-my-site' ), $armed ? self::PASS : self::FAIL, 10, $armed ? '' : __( 'Anyone who gets admin powers can use them straight away.', 'baltoro-secure-my-site' ), null, __( 'Go to Baltoro Security > Approvals and turn approvals on.', 'baltoro-secure-my-site' ), self::link( \SWPH\Admin\Page::url( 'swph-approvals' ), __( 'Turn on approvals', 'baltoro-secure-my-site' ) ) ) ) );
		}

		$hidden = Admins::hidden();
		$names  = implode( ', ', wp_list_pluck( $hidden, 'login' ) );
		$out[]  = self::about(
			'find-hidden-admin-accounts',
			self::when_open(
				__( 'Hidden administrator accounts found', 'baltoro-secure-my-site' ),
				self::make(
					'login',
					__( 'No hidden administrator accounts', 'baltoro-secure-my-site' ),
					array() === $hidden ? self::PASS : self::FAIL,
					10,
					/* translators: %s: comma-separated usernames. */
					array() === $hidden ? '' : sprintf( __( 'These powerful accounts are in the database but hidden from the Users screen: %s. This is a common sign of a hacked site.', 'baltoro-secure-my-site' ), $names ),
					null,
					__( 'Find the plugin or code that hides them, remove it, then delete the accounts. If you did not create them, treat the site as hacked: change all passwords and check your files.', 'baltoro-secure-my-site' )
				)
			)
		);

		$open   = (int) get_option( 'users_can_register', 0 ) && ! is_multisite();
		$role   = (string) get_option( 'default_role', 'subscriber' );
		$risky  = $open && ! Accounts::basic_role( $role );
		$locked = (bool) Settings::get( 'lock_registration', false ) && Settings::module_enabled( 'hardening' );
		if ( $risky ) {
			/* translators: %s: role name. */
			$out[] = self::about( 'lock-registration-settings', self::make( 'login', __( 'New sign-ups get more than a basic role', 'baltoro-secure-my-site' ), self::FAIL, 5, sprintf( __( 'Anyone can register, and new accounts get the "%s" role.', 'baltoro-secure-my-site' ), $role ), 'default_role', __( 'Set New User Default Role to Subscriber under Settings > General.', 'baltoro-secure-my-site' ) ) );
		}
		$out[] = self::about( 'lock-registration-settings', self::when_open( __( 'Sign-up settings are not locked', 'baltoro-secure-my-site' ), self::make( 'login', __( 'Sign-up settings are locked', 'baltoro-secure-my-site' ), $locked ? self::PASS : self::WARN, 3, $locked ? '' : __( 'A plugin bug that can change settings could open sign-ups to new administrators.', 'baltoro-secure-my-site' ), 'lock_registration' ) ) );

		$out[] = self::leaked_passwords();

		$mode  = Accounts::app_password_mode();
		$out[] = self::about( 'application-passwords', self::when_open( __( 'Every account can create application passwords', 'baltoro-secure-my-site' ), self::make( 'login', __( 'Application passwords are limited', 'baltoro-secure-my-site' ), 'all' === $mode ? self::WARN : self::PASS, 2, 'all' === $mode ? __( 'Every account can create passwords that skip two-factor login for apps and the REST API.', 'baltoro-secure-my-site' ) : '', 'app_passwords_limit' ) ) );

		$slug  = LoginUrl::slug();
		$out[] = self::about( 'custom-login-url', self::make( 'login', __( 'Custom login address (obscurity, no points)', 'baltoro-secure-my-site' ), self::INFO, 0, '' === $slug ? __( 'Off. It cuts bot noise but is not real protection, so it adds no points.', 'baltoro-secure-my-site' ) : __( 'On.', 'baltoro-secure-my-site' ) ) );
		return $out;
	}

	/**
	 * The leaked password check.
	 *
	 * @return array
	 */
	private static function leaked_passwords(): array {
		$title = __( 'Leaked passwords are refused', 'baltoro-secure-my-site' );
		if ( ! LeakedPasswords::on() ) {
			return self::make( 'login', __( 'Leaked passwords are accepted', 'baltoro-secure-my-site' ), self::WARN, 3, __( 'Attackers log in with passwords stolen from other sites. The check asks Have I Been Pwned and sends only the first 5 characters of a hash, never the password.', 'baltoro-secure-my-site' ), 'leaked_passwords' );
		}
		$names = LeakedPasswords::flagged_logins();
		if ( array() === $names ) {
			return self::make( 'login', $title, self::PASS, 3 );
		}
		/* translators: %s: comma-separated usernames. */
		return self::make( 'login', __( 'Some accounts use a leaked password', 'baltoro-secure-my-site' ), self::FAIL, 3, sprintf( __( 'These accounts use a password from a known data breach: %s.', 'baltoro-secure-my-site' ), implode( ', ', $names ) ), null, __( 'Ask each person to change their password, or send them a reset link from the Users screen.', 'baltoro-secure-my-site' ) );
	}

	/**
	 * Checks on what the site gives away.
	 *
	 * @return array[]
	 */
	private static function exposed(): array {
		$on    = Settings::module_enabled( 'hardening' );
		$mode  = $on ? Exposure::xmlrpc_mode() : 'on';
		$out   = array();
		$out[] = self::about( 'disable-xml-rpc', self::when_open( __( 'XML-RPC is fully open', 'baltoro-secure-my-site' ), self::make( 'exposed', __( 'XML-RPC is off or limited', 'baltoro-secure-my-site' ), 'on' === $mode ? self::FAIL : self::PASS, 5, 'on' === $mode ? __( 'XML-RPC lets one request try hundreds of passwords.', 'baltoro-secure-my-site' ) : '', 'xmlrpc_limited' ) ) );
		$out[] = self::about( 'hide-wordpress-usernames', self::when_open( __( 'The REST API shows your user list', 'baltoro-secure-my-site' ), self::make( 'exposed', __( 'The REST API hides the user list', 'baltoro-secure-my-site' ), $on && ( Settings::get( 'hide_rest_users' ) || Settings::get( 'rest_login_only' ) ) ? self::PASS : self::FAIL, 3, __( 'Visitors can list every author\'s username at /wp-json/wp/v2/users.', 'baltoro-secure-my-site' ), 'hide_rest_users' ) ) );
		$out[] = self::about( 'hide-wordpress-usernames', self::when_open( __( 'Author scans can reveal usernames', 'baltoro-secure-my-site' ), self::make( 'exposed', __( 'Author scans are blocked', 'baltoro-secure-my-site' ), $on && Settings::get( 'block_author_scans' ) ? self::PASS : self::FAIL, 3, __( 'Visiting /?author=1 reveals usernames.', 'baltoro-secure-my-site' ), 'block_author_scans' ) ) );
		$out[] = self::about( 'disable-pingbacks', self::when_open( __( 'Pingbacks are on', 'baltoro-secure-my-site' ), self::make( 'exposed', __( 'Pingbacks are off', 'baltoro-secure-my-site' ), $on && Settings::get( 'disable_pingbacks' ) ? self::PASS : self::WARN, 2, __( 'Pingbacks can be used to attack other sites through yours.', 'baltoro-secure-my-site' ), 'disable_pingbacks' ) ) );
		return $out;
	}

	/**
	 * WordPress settings and file checks.
	 *
	 * @return array[]
	 */
	private static function config(): array {
		$out   = array();
		$out[] = self::about( 'disable-file-editor', self::when_open( __( 'The file editor is on', 'baltoro-secure-my-site' ), self::make( 'config', __( 'The file editor is off', 'baltoro-secure-my-site' ), Config::editor_off() ? self::PASS : self::FAIL, 5, __( 'Anyone who gets into an admin account can change your theme and plugin code from the dashboard.', 'baltoro-secure-my-site' ), 'disable_file_editor' ) ) );

		$shown = Config::errors_shown();
		$out[] = self::about( 'hide-php-errors', self::when_open( __( 'Visitors can see PHP errors', 'baltoro-secure-my-site' ), self::make( 'config', __( 'PHP errors are hidden from visitors', 'baltoro-secure-my-site' ), $shown ? self::FAIL : self::PASS, 5, $shown ? __( 'WP_DEBUG is on and errors show on pages, which reveals file paths.', 'baltoro-secure-my-site' ) : '', 'hide_errors', __( 'Set WP_DEBUG_DISPLAY to false in wp-config.php.', 'baltoro-secure-my-site' ) ) ) );

		if ( Playground::is() ) {
			$out[] = self::about( 'file-permissions-check', self::make( 'config', __( 'File permissions and the debug log (not checked in this demo)', 'baltoro-secure-my-site' ), self::INFO, 0, __( 'This demo runs in your browser, where every file is open to change. On a real host these checks look at wp-config.php, your folders and debug.log.', 'baltoro-secure-my-site' ) ) );
		} elseif ( Config::public_debug_log() ) {
			$protected = in_array( 'sensitive_files', Htaccess::active(), true );
			$out[]     = self::about( 'file-permissions-check', self::when_open( __( 'The debug log is public', 'baltoro-secure-my-site' ), self::make( 'config', __( 'The debug log is not public', 'baltoro-secure-my-site' ), $protected ? self::PASS : self::FAIL, 3, __( 'debug.log is written to a public folder.', 'baltoro-secure-my-site' ), Htaccess::available() ? 'htaccess_sensitive_files' : null, __( 'Point WP_DEBUG_LOG at a file outside the web root, or turn it off when you are done.', 'baltoro-secure-my-site' ) ) ) );
		}

		if ( Config::https_ready() ) {
			$ssl   = Config::ssl_admin_on() || ( Settings::get( 'force_ssl_admin' ) && Settings::module_enabled( 'hardening' ) );
			$out[] = self::about( 'force-https-admin', self::when_open( __( 'HTTPS is not forced for logins and the admin area', 'baltoro-secure-my-site' ), self::make( 'config', __( 'Logins and the admin area use HTTPS', 'baltoro-secure-my-site' ), $ssl ? self::PASS : self::WARN, 5, '', 'force_ssl_admin' ) ) );
		} else {
			$out[] = self::about( 'force-https-admin', self::make( 'config', __( 'The site doesn\'t use HTTPS', 'baltoro-secure-my-site' ), self::FAIL, 5, __( 'Passwords are sent unencrypted.', 'baltoro-secure-my-site' ), null, __( 'The plugin can\'t do this for you. Ask your host for a free certificate (most offer Let\'s Encrypt), then change both addresses under Settings > General to https://.', 'baltoro-secure-my-site' ) ) );
		}

		if ( ! Playground::is() ) {
			$out[] = Files::config_permissions();
			$out[] = Files::folder_permissions();
		}
		$out = array_merge( $out, Files::unused() );
		return array_values( array_filter( $out ) );
	}

	/**
	 * Plugins update themselves.
	 *
	 * @return array
	 */
	private static function updates(): array {
		$title = __( 'Plugins update themselves', 'baltoro-secure-my-site' );
		$link  = self::link( is_multisite() ? network_admin_url( 'plugins.php' ) : admin_url( 'plugins.php' ), __( 'Open Plugins', 'baltoro-secure-my-site' ) );
		if ( ! AutoUpdates::allowed() ) {
			return self::about( 'plugin-auto-updates', self::make( 'config', __( 'Automatic plugin updates are switched off', 'baltoro-secure-my-site' ), self::INFO, 0, __( 'Automatic plugin updates are switched off on this site, by wp-config.php or a plugin. Keep plugins up to date by hand.', 'baltoro-secure-my-site' ) ) );
		}
		$off = AutoUpdates::off();
		if ( array() === $off ) {
			return self::about( 'plugin-auto-updates', self::make( 'config', $title, self::PASS, 3 ) );
		}
		$names = array_values( $off );
		$shown = implode( ', ', array_slice( $names, 0, 5 ) );
		if ( count( $names ) > 5 ) {
			/* translators: 1: plugin names, 2: number of other plugins. */
			$shown = sprintf( __( '%1$s and %2$d more', 'baltoro-secure-my-site' ), $shown, count( $names ) - 5 );
		}
		/* translators: %s: plugin names. */
		$detail = sprintf( __( 'Auto-updates are off for: %s. Most attacks use flaws that already have a fix.', 'baltoro-secure-my-site' ), $shown );
		$fix    = AutoUpdates::own_on() ? null : 'auto_update_self';
		/* translators: %s: plugin name. */
		$title = 1 === count( $names ) ? sprintf( __( '%s doesn\'t update itself', 'baltoro-secure-my-site' ), $names[0] ) : __( 'Some plugins don\'t update themselves', 'baltoro-secure-my-site' );
		return self::about( 'plugin-auto-updates', self::make( 'config', $title, self::WARN, 3, $detail, $fix, __( 'On the Plugins screen, choose "Enable auto-updates" for each plugin you trust its developer to keep working.', 'baltoro-secure-my-site' ), $link ) );
	}

	/**
	 * .htaccess and header checks.
	 *
	 * @return array[]
	 */
	private static function server(): array {
		$out     = array();
		$fw_mode = Firewall::active() ? Firewall::mode() : 'off';
		$open    = 'log' === $fw_mode ? __( 'The firewall is watching but not blocking', 'baltoro-secure-my-site' ) : __( 'The firewall is off', 'baltoro-secure-my-site' );
		$out[]   = self::about(
			'firewall',
			self::when_open(
				$open,
				self::make(
					'server',
					__( 'A firewall checks every request', 'baltoro-secure-my-site' ),
					'on' === $fw_mode ? self::PASS : ( 'log' === $fw_mode ? self::WARN : self::FAIL ),
					10,
					'log' === $fw_mode ? __( 'The firewall is watching only, so attacks still get through.', 'baltoro-secure-my-site' ) : __( 'Requests that carry SQL injection, script injection or file probes reach WordPress and your plugins.', 'baltoro-secure-my-site' ),
					'firewall_on',
					__( 'Turn the firewall on under Baltoro Security > Firewall.', 'baltoro-secure-my-site' ),
					self::link( \SWPH\Admin\Page::url( \SWPH\Admin\Page::FIREWALL ), __( 'Open the firewall', 'baltoro-secure-my-site' ) )
				)
			)
		);
		$weights = array(
			'uploads_php'     => 5,
			'upgrade_php'     => 3,
			'includes_php'    => 2,
			'sensitive_files' => 3,
			'no_listing'      => 2,
			'exposed_files'   => 3,
		);
		if ( Htaccess::available() ) {
			$active   = Htaccess::active();
			$problems = array(
				'uploads_php'     => __( 'PHP files in the uploads folder are not blocked', 'baltoro-secure-my-site' ),
				'upgrade_php'     => __( 'PHP files in wp-content/upgrade are not blocked', 'baltoro-secure-my-site' ),
				'includes_php'    => __( 'PHP files in wp-includes can be opened directly', 'baltoro-secure-my-site' ),
				'sensitive_files' => __( 'No rule protects wp-config.php, .htaccess, readme.html, license.txt and install.php', 'baltoro-secure-my-site' ),
				'no_listing'      => __( 'Folder listings are not turned off', 'baltoro-secure-my-site' ),
				'exposed_files'   => __( 'Backups, logs, database dumps, .git and .env files are not blocked', 'baltoro-secure-my-site' ),
			);
			foreach ( Htaccess::labels() as $rule => $label ) {
				$out[] = self::about( 'htaccess-security-rules', self::when_open( $problems[ $rule ] ?? $label, self::make( 'server', $label, in_array( $rule, $active, true ) ? self::PASS : self::FAIL, $weights[ $rule ], '', 'htaccess_' . $rule ) ) );
			}
		} else {
			$out[] = self::about( 'htaccess-security-rules', self::make( 'server', __( 'Server rules', 'baltoro-secure-my-site' ), self::INFO, 0, __( 'This server does not use .htaccess files, so the rules can\'t be added or checked here. Baltoro Security > Hardening shows rules you can give your host.', 'baltoro-secure-my-site' ) ) );
		}

		$on    = Settings::module_enabled( 'hardening' );
		$basic = $on && Settings::get( 'header_nosniff' ) && Settings::get( 'header_referrer' ) && Settings::get( 'header_powered_by' );
		$out[] = self::about( 'security-headers', self::when_open( __( 'Basic security headers are not sent', 'baltoro-secure-my-site' ), self::make( 'server', __( 'Basic security headers are sent', 'baltoro-secure-my-site' ), $basic ? self::PASS : self::WARN, 3, '', 'header_basic' ) ) );
		$out[] = self::about( 'security-headers', self::when_open( __( 'Other sites can frame your pages', 'baltoro-secure-my-site' ), self::make( 'server', __( 'Other sites can\'t frame your pages', 'baltoro-secure-my-site' ), $on && Settings::get( 'header_frames' ) ? self::PASS : self::WARN, 2, '', 'header_frames' ) ) );
		if ( Config::https_ready() ) {
			$out[] = self::about( 'security-headers', self::when_open( __( 'Browsers are not told to always use HTTPS', 'baltoro-secure-my-site' ), self::make( 'server', __( 'Browsers are told to always use HTTPS', 'baltoro-secure-my-site' ), $on && Settings::get( 'header_hsts' ) ? self::PASS : self::WARN, 2, __( 'Only turn this on once every page and subdomain you use works over HTTPS.', 'baltoro-secure-my-site' ), 'header_hsts' ) ) );
		}
		return $out;
	}

	/**
	 * The malware scan check.
	 *
	 * @return array
	 */
	private static function malware(): array {
		$title = __( 'No malware found in your files and database', 'baltoro-secure-my-site' );
		$link  = self::link( \SWPH\Admin\Page::url( \SWPH\Admin\Page::MALWARE ), __( 'Open the malware scan', 'baltoro-secure-my-site' ) );
		$last  = Scan::last();
		if ( array() === $last ) {
			return self::about( 'malware-scan', self::make( 'watch', __( 'Your files have not been scanned for malware', 'baltoro-secure-my-site' ), self::WARN, 10, __( 'No scan has run yet.', 'baltoro-secure-my-site' ), 'malware_weekly', __( 'Run a scan, and let it run every week, under Baltoro Security > Malware scan.', 'baltoro-secure-my-site' ), $link ) );
		}
		$open = count( Scan::open_findings( $last ) );
		if ( $open > 0 ) {
			/* translators: %d: number of files. */
			return self::about( 'malware-scan', self::make( 'watch', __( 'The malware scan flagged some files', 'baltoro-secure-my-site' ), self::FAIL, 10, sprintf( _n( 'The last scan flagged %d file.', 'The last scan flagged %d files.', $open, 'baltoro-secure-my-site' ), $open ), null, __( 'Open Baltoro Security > Malware scan and review each file. If you did not put it there, restore it from a clean copy or a backup, then change your passwords.', 'baltoro-secure-my-site' ), $link ) );
		}
		$rows = count( Scan::alarming_rows( $last ) );
		if ( $rows > 0 ) {
			/* translators: %d: number of places. */
			return self::about( 'malware-scan', self::make( 'watch', __( 'The malware scan flagged code in your database', 'baltoro-secure-my-site' ), self::FAIL, 10, sprintf( _n( 'The last scan flagged %d place in the database.', 'The last scan flagged %d places in the database.', $rows, 'baltoro-secure-my-site' ), $rows ), null, __( 'Open Baltoro Security > Malware scan and review each one. If you did not add the code, remove it or restore a backup, then change your passwords.', 'baltoro-secure-my-site' ), $link ) );
		}
		if ( 'off' === Scan::schedule() ) {
			return self::about( 'malware-scan', self::make( 'watch', __( 'Malware scans don\'t run on their own', 'baltoro-secure-my-site' ), self::WARN, 10, __( 'The last scan found nothing, but scans don\'t run on their own.', 'baltoro-secure-my-site' ), 'malware_weekly', __( 'Turn on the weekly scan under Baltoro Security > Malware scan.', 'baltoro-secure-my-site' ), $link ) );
		}
		return self::about( 'malware-scan', self::make( 'watch', $title, self::PASS, 10 ) );
	}

	/**
	 * Known flaws in installed plugins and themes. Adds no points while it is
	 * off: using an outside service is the owner's choice and never costs score.
	 *
	 * @return array
	 */
	private static function vulnerable(): array {
		$title  = __( 'No plugin or theme with a known security flaw', 'baltoro-secure-my-site' );
		$link   = self::link( \SWPH\Admin\Page::url( \SWPH\Admin\Page::VULNS ), __( 'Open Vulnerabilities', 'baltoro-secure-my-site' ) );
		$status = Monitor::status();
		if ( 'found' === $status ) {
			$open  = Monitor::open();
			$names = implode( ', ', array_slice( array_column( $open, 'name' ), 0, 5 ) );
			if ( count( $open ) > 5 ) {
				/* translators: 1: plugin names, 2: number of other plugins. */
				$names = sprintf( __( '%1$s and %2$d more', 'baltoro-secure-my-site' ), $names, count( $open ) - 5 );
			}
			/* translators: %s: plugin and theme names. */
			return self::about( 'vulnerable-plugin-alerts', self::when_open( __( 'A plugin or theme has a known security flaw', 'baltoro-secure-my-site' ), self::make( 'watch', $title, self::FAIL, 10, sprintf( __( 'May be affected: %s.', 'baltoro-secure-my-site' ), $names ), null, __( 'Open Baltoro Security > Vulnerabilities to see what to update.', 'baltoro-secure-my-site' ), $link ) ) );
		}
		if ( 'clean' === $status ) {
			if ( array() !== Monitor::open( true ) ) {
				$title = __( 'No plugin or theme with a known security flaw, besides those you have hidden', 'baltoro-secure-my-site' );
			}
			return self::about( 'vulnerable-plugin-alerts', self::make( 'watch', $title, self::PASS, 10 ) );
		}
		if ( 'off' === $status ) {
			return self::about( 'vulnerable-plugin-alerts', self::make( 'watch', __( 'Known flaws in plugins and themes (optional, no points)', 'baltoro-secure-my-site' ), self::INFO, 0, __( 'Not checked. Connected sites can compare their plugins and themes with a list of known flaws.', 'baltoro-secure-my-site' ), null, '', $link ) );
		}
		$detail = 'partial' === $status
			/* translators: %s: plugin and theme names. */
			? sprintf( __( 'Installed since the last check, so not compared yet: %s.', 'baltoro-secure-my-site' ), implode( ', ', array_slice( Monitor::not_checked(), 0, 5 ) ) )
			: __( 'The list of known flaws is missing or out of date.', 'baltoro-secure-my-site' );
		return self::about( 'vulnerable-plugin-alerts', self::when_open( __( 'Plugins and themes have not been fully checked for known flaws', 'baltoro-secure-my-site' ), self::make( 'watch', $title, self::WARN, 5, $detail, null, __( 'Open Baltoro Security > Vulnerabilities and press Check now.', 'baltoro-secure-my-site' ), $link ) ) );
	}

	/**
	 * Tampering checks.
	 *
	 * @return array[]
	 */
	private static function watch(): array {
		$out  = array();
		$core = CoreFiles::last();
		if ( Playground::is() ) {
			$out[] = self::about( 'wordpress-core-file-check', self::make( 'watch', __( 'Core files match WordPress.org (not checked in this demo)', 'baltoro-secure-my-site' ), self::INFO, 0, __( 'This demo runs a trimmed copy of WordPress made for browsers, so its files differ from the official ones on purpose. On a real site this check finds files that were changed or added.', 'baltoro-secure-my-site' ) ) );
		} elseif ( null === $core ) {
			$out[] = self::about( 'wordpress-core-file-check', self::make( 'watch', __( 'Core files have not been checked yet', 'baltoro-secure-my-site' ), self::WARN, 5, __( 'Not checked yet. The check sends only your WordPress version and language to WordPress.org.', 'baltoro-secure-my-site' ), 'core_scan' ) );
		} elseif ( isset( $core['error'] ) ) {
			$out[] = self::about( 'wordpress-core-file-check', self::make( 'watch', __( 'Core files could not be checked', 'baltoro-secure-my-site' ), self::WARN, 5, (string) $core['error'], 'core_scan' ) );
		} else {
			$bad    = (int) ( $core['modified_count'] ?? 0 ) + (int) ( $core['extra_count'] ?? 0 );
			$stale  = ( $core['version'] ?? '' ) !== $GLOBALS['wp_version'];
			$detail = array();
			if ( ! empty( $core['modified'] ) ) {
				/* translators: %s: file list. */
				$detail[] = sprintf( __( 'Changed: %s', 'baltoro-secure-my-site' ), implode( ', ', (array) $core['modified'] ) );
			}
			if ( ! empty( $core['extra'] ) ) {
				/* translators: %s: file list. */
				$detail[] = sprintf( __( 'Not part of WordPress: %s', 'baltoro-secure-my-site' ), implode( ', ', (array) $core['extra'] ) );
			}
			if ( $stale ) {
				$detail[] = __( 'WordPress was updated since the last check.', 'baltoro-secure-my-site' );
			}
			$status = $bad > 0 ? self::FAIL : ( $stale ? self::WARN : self::PASS );
			$open   = $bad > 0 ? __( 'Core files don\'t match WordPress.org', 'baltoro-secure-my-site' ) : __( 'Core files need a new check', 'baltoro-secure-my-site' );
			$out[]  = self::about( 'wordpress-core-file-check', self::when_open( $open, self::make( 'watch', __( 'Core files match WordPress.org', 'baltoro-secure-my-site' ), $status, 5, implode( ' ', $detail ), 'core_scan', $bad > 0 ? __( 'Reinstall WordPress from Dashboard > Updates, which replaces core files without touching your content. Then delete any files listed as not part of WordPress.', 'baltoro-secure-my-site' ) : '' ) ) );
		}

		if ( Scan::visible() ) {
			$out[] = self::malware();
		}
		if ( Monitor::visible() ) {
			$out[] = self::vulnerable();
		}

		$reviewed = MustUse::reviewed();
		$now      = MustUse::current();
		if ( null === $reviewed ) {
			$out[] = self::about( 'must-use-plugins-monitor', self::when_open( __( 'Must-use plugins and drop-ins need a review', 'baltoro-secure-my-site' ), self::make( 'watch', __( 'Must-use plugins and drop-ins are reviewed', 'baltoro-secure-my-site' ), array() === $now ? self::PASS : self::WARN, 3, array() === $now ? '' : implode( ', ', array_keys( $now ) ), 'mu_review', __( 'These files run on every page and have no off switch. Check you know each one, then mark them as reviewed.', 'baltoro-secure-my-site' ) ) ) );
			if ( array() === $now ) {
				MustUse::review();
			}
		} else {
			$diff   = MustUse::diff( $reviewed, $now );
			$parts  = array();
			$labels = array(
				/* translators: %s: file list. */
				'added'   => __( 'New: %s', 'baltoro-secure-my-site' ),
				/* translators: %s: file list. */
				'changed' => __( 'Changed: %s', 'baltoro-secure-my-site' ),
				/* translators: %s: file list. */
				'removed' => __( 'Removed: %s', 'baltoro-secure-my-site' ),
			);
			foreach ( $labels as $key => $label ) {
				if ( array() !== $diff[ $key ] ) {
					$parts[] = sprintf( $label, implode( ', ', $diff[ $key ] ) );
				}
			}
			$out[] = self::about( 'must-use-plugins-monitor', self::when_open( __( 'Must-use plugins or drop-ins have changed', 'baltoro-secure-my-site' ), self::make( 'watch', __( 'No new must-use plugins or drop-ins', 'baltoro-secure-my-site' ), array() === $parts ? self::PASS : self::FAIL, 3, implode( ' ', $parts ), 'mu_review', __( 'Check each file. If you or a plugin you trust added it, mark the list as reviewed. If not, delete it and check the site for other changes.', 'baltoro-secure-my-site' ) ) ) );
		}
		return $out;
	}
}
