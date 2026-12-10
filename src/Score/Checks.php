<?php
/**
 * Every check in the security score.
 *
 * @package SWPH
 */

namespace SWPH\Score;

use SWPH\Hardening\Accounts;
use SWPH\Hardening\Config;
use SWPH\Hardening\Exposure;
use SWPH\Hardening\Htaccess;
use SWPH\Hardening\LoginUrl;
use SWPH\Scan\Admins;
use SWPH\Scan\CoreFiles;
use SWPH\Scan\MustUse;
use SWPH\Settings;
use SWPH\TwoFactor\Account;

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
	 * @param string      $title  What is checked.
	 * @param string      $status Status.
	 * @param int         $weight Points.
	 * @param string      $detail What we found.
	 * @param string|null $fix    One-click fix ID.
	 * @param string      $help   How to fix it by hand.
	 */
	public static function make( string $group, string $title, string $status, int $weight, string $detail = '', ?string $fix = null, string $help = '' ): array {
		return array(
			'group'  => $group,
			'title'  => $title,
			'status' => $status,
			'weight' => $weight,
			'detail' => $detail,
			'fix'    => self::PASS === $status ? null : $fix,
			'help'   => self::PASS === $status ? '' : $help,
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
		$checks = array_merge( self::login(), self::exposed(), self::config(), self::server(), self::watch() );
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
			? self::make( 'login', __( 'Failed logins are limited', 'baltoro-secure-my-site' ), self::PASS, 10 )
			: self::make( 'login', __( 'Failed logins are limited', 'baltoro-secure-my-site' ), self::FAIL, 10, __( 'Login protection is switched off in wp-config.php.', 'baltoro-secure-my-site' ), null, __( 'Remove SWPH_DISABLE_LOGIN from wp-config.php.', 'baltoro-secure-my-site' ) );

		$required = Settings::module_enabled( 'twofa' ) && in_array( 'administrator', (array) Settings::get( 'twofa_roles', array() ), true );
		$out[]    = self::make( 'login', __( 'Administrators must use two-factor login', 'baltoro-secure-my-site' ), $required ? self::PASS : self::FAIL, 10, '', null, __( 'Turn two-factor login back on for administrators.', 'baltoro-secure-my-site' ) );

		$me = get_current_user_id();
		if ( $me && Settings::module_enabled( 'twofa' ) ) {
			$enrolled = Account::enrolled( $me );
			$out[]    = self::make( 'login', __( 'Your account uses an authenticator app', 'baltoro-secure-my-site' ), $enrolled ? self::PASS : self::WARN, 5, $enrolled ? '' : __( 'You get codes by email until you set up an app.', 'baltoro-secure-my-site' ), null, __( 'Open your profile and set up an authenticator app under Two-factor login.', 'baltoro-secure-my-site' ) );
		}

		if ( ! is_multisite() && class_exists( 'SWPH_Gate_Enforcer', false ) ) {
			$armed = \SWPH_Gate_Enforcer::armed();
			$out[] = self::make( 'login', __( 'New admins need your approval', 'baltoro-secure-my-site' ), $armed ? self::PASS : self::FAIL, 10, $armed ? '' : __( 'Anyone who gets admin powers can use them straight away.', 'baltoro-secure-my-site' ), null, __( 'Go to Security > Approvals and turn approvals on.', 'baltoro-secure-my-site' ) );
		}

		$hidden = Admins::hidden();
		$names  = implode( ', ', wp_list_pluck( $hidden, 'login' ) );
		$out[]  = self::make(
			'login',
			__( 'No hidden administrator accounts', 'baltoro-secure-my-site' ),
			array() === $hidden ? self::PASS : self::FAIL,
			10,
			/* translators: %s: comma-separated usernames. */
			array() === $hidden ? '' : sprintf( __( 'These powerful accounts are in the database but hidden from the Users screen: %s. This is a common sign of a hacked site.', 'baltoro-secure-my-site' ), $names ),
			null,
			__( 'Find the plugin or code that hides them, remove it, then delete the accounts. If you did not create them, treat the site as hacked: change all passwords and check your files.', 'baltoro-secure-my-site' )
		);

		$open   = (int) get_option( 'users_can_register', 0 ) && ! is_multisite();
		$role   = (string) get_option( 'default_role', 'subscriber' );
		$risky  = $open && ! Accounts::basic_role( $role );
		$locked = (bool) Settings::get( 'lock_registration', false ) && Settings::module_enabled( 'hardening' );
		if ( $risky ) {
			/* translators: %s: role name. */
			$out[] = self::make( 'login', __( 'Sign-ups get a basic role', 'baltoro-secure-my-site' ), self::FAIL, 5, sprintf( __( 'Anyone can register, and new accounts get the "%s" role.', 'baltoro-secure-my-site' ), $role ), null, __( 'Set New User Default Role to Subscriber under Settings > General.', 'baltoro-secure-my-site' ) );
		}
		$out[] = self::make( 'login', __( 'Sign-up settings are locked', 'baltoro-secure-my-site' ), $locked ? self::PASS : self::WARN, 3, $locked ? '' : __( 'A plugin bug that can change settings could open sign-ups to new administrators.', 'baltoro-secure-my-site' ), 'lock_registration' );

		$mode  = Accounts::app_password_mode();
		$out[] = self::make( 'login', __( 'Application passwords are limited', 'baltoro-secure-my-site' ), 'all' === $mode ? self::WARN : self::PASS, 2, 'all' === $mode ? __( 'Every account can create passwords that skip two-factor login for apps and the REST API.', 'baltoro-secure-my-site' ) : '', 'app_passwords_limit' );

		$slug  = LoginUrl::slug();
		$out[] = self::make( 'login', __( 'Custom login address (obscurity, no points)', 'baltoro-secure-my-site' ), self::INFO, 0, '' === $slug ? __( 'Off. It cuts bot noise but is not real protection, so it adds no points.', 'baltoro-secure-my-site' ) : __( 'On.', 'baltoro-secure-my-site' ) );
		return $out;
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
		$out[] = self::make( 'exposed', __( 'XML-RPC is off or limited', 'baltoro-secure-my-site' ), 'on' === $mode ? self::FAIL : self::PASS, 5, 'on' === $mode ? __( 'XML-RPC lets one request try hundreds of passwords.', 'baltoro-secure-my-site' ) : '', 'xmlrpc_limited' );
		$out[] = self::make( 'exposed', __( 'The REST API hides the user list', 'baltoro-secure-my-site' ), $on && ( Settings::get( 'hide_rest_users' ) || Settings::get( 'rest_login_only' ) ) ? self::PASS : self::FAIL, 3, __( 'Visitors can list every author\'s username at /wp-json/wp/v2/users.', 'baltoro-secure-my-site' ), 'hide_rest_users' );
		$out[] = self::make( 'exposed', __( 'Author scans are blocked', 'baltoro-secure-my-site' ), $on && Settings::get( 'block_author_scans' ) ? self::PASS : self::FAIL, 3, __( 'Visiting /?author=1 reveals usernames.', 'baltoro-secure-my-site' ), 'block_author_scans' );
		$out[] = self::make( 'exposed', __( 'Pingbacks are off', 'baltoro-secure-my-site' ), $on && Settings::get( 'disable_pingbacks' ) ? self::PASS : self::WARN, 2, __( 'Pingbacks can be used to attack other sites through yours.', 'baltoro-secure-my-site' ), 'disable_pingbacks' );
		return $out;
	}

	/**
	 * WordPress settings and file checks.
	 *
	 * @return array[]
	 */
	private static function config(): array {
		$out   = array();
		$out[] = self::make( 'config', __( 'The file editor is off', 'baltoro-secure-my-site' ), Config::editor_off() ? self::PASS : self::FAIL, 5, __( 'Anyone who gets into an admin account can change your theme and plugin code from the dashboard.', 'baltoro-secure-my-site' ), 'disable_file_editor' );

		$shown = Config::errors_shown();
		$out[] = self::make( 'config', __( 'PHP errors are hidden from visitors', 'baltoro-secure-my-site' ), $shown ? self::FAIL : self::PASS, 5, $shown ? __( 'WP_DEBUG is on and errors show on pages, which reveals file paths.', 'baltoro-secure-my-site' ) : '', 'hide_errors', __( 'Set WP_DEBUG_DISPLAY to false in wp-config.php.', 'baltoro-secure-my-site' ) );

		if ( Config::public_debug_log() ) {
			$protected = in_array( 'sensitive_files', Htaccess::active(), true );
			$out[]     = self::make( 'config', __( 'The debug log is not public', 'baltoro-secure-my-site' ), $protected ? self::PASS : self::FAIL, 3, __( 'debug.log is written to a public folder.', 'baltoro-secure-my-site' ), Htaccess::available() ? 'htaccess_sensitive_files' : null, __( 'Point WP_DEBUG_LOG at a file outside the web root, or turn it off when you are done.', 'baltoro-secure-my-site' ) );
		}

		if ( Config::https_ready() ) {
			$ssl   = Config::ssl_admin_on() || ( Settings::get( 'force_ssl_admin' ) && Settings::module_enabled( 'hardening' ) );
			$out[] = self::make( 'config', __( 'Logins and the admin area use HTTPS', 'baltoro-secure-my-site' ), $ssl ? self::PASS : self::WARN, 5, '', 'force_ssl_admin' );
		} else {
			$out[] = self::make( 'config', __( 'The site uses HTTPS', 'baltoro-secure-my-site' ), self::FAIL, 5, __( 'Passwords are sent unencrypted.', 'baltoro-secure-my-site' ), null, __( 'Ask your host for a free certificate (most offer Let\'s Encrypt), then change both addresses under Settings > General to https://.', 'baltoro-secure-my-site' ) );
		}

		$out[] = Files::config_permissions();
		$out[] = Files::folder_permissions();
		$out   = array_merge( $out, Files::unused() );
		return array_values( array_filter( $out ) );
	}

	/**
	 * .htaccess and header checks.
	 *
	 * @return array[]
	 */
	private static function server(): array {
		$out     = array();
		$weights = array(
			'uploads_php'     => 5,
			'includes_php'    => 2,
			'sensitive_files' => 3,
			'no_listing'      => 2,
			'exposed_files'   => 3,
		);
		if ( Htaccess::available() ) {
			$active = Htaccess::active();
			foreach ( Htaccess::labels() as $rule => $label ) {
				$out[] = self::make( 'server', $label, in_array( $rule, $active, true ) ? self::PASS : self::FAIL, $weights[ $rule ], '', 'htaccess_' . $rule );
			}
		} else {
			$out[] = self::make( 'server', __( 'Server rules', 'baltoro-secure-my-site' ), self::INFO, 0, __( 'This server does not use .htaccess files, so the rules can\'t be added or checked here. Security > Hardening shows rules you can give your host.', 'baltoro-secure-my-site' ) );
		}

		$on    = Settings::module_enabled( 'hardening' );
		$basic = $on && Settings::get( 'header_nosniff' ) && Settings::get( 'header_referrer' ) && Settings::get( 'header_powered_by' );
		$out[] = self::make( 'server', __( 'Basic security headers are sent', 'baltoro-secure-my-site' ), $basic ? self::PASS : self::WARN, 3, '', 'header_basic' );
		$out[] = self::make( 'server', __( 'Other sites can\'t frame your pages', 'baltoro-secure-my-site' ), $on && Settings::get( 'header_frames' ) ? self::PASS : self::WARN, 2, '', 'header_frames' );
		if ( Config::https_ready() ) {
			$out[] = self::make( 'server', __( 'Browsers are told to always use HTTPS', 'baltoro-secure-my-site' ), $on && Settings::get( 'header_hsts' ) ? self::PASS : self::WARN, 2, __( 'Only turn this on once every page and subdomain you use works over HTTPS.', 'baltoro-secure-my-site' ), 'header_hsts' );
		}
		return $out;
	}

	/**
	 * Tampering checks.
	 *
	 * @return array[]
	 */
	private static function watch(): array {
		$out  = array();
		$core = CoreFiles::last();
		if ( null === $core ) {
			$out[] = self::make( 'watch', __( 'Core files match WordPress.org', 'baltoro-secure-my-site' ), self::WARN, 5, __( 'Not checked yet. The check sends only your WordPress version and language to WordPress.org.', 'baltoro-secure-my-site' ), 'core_scan' );
		} elseif ( isset( $core['error'] ) ) {
			$out[] = self::make( 'watch', __( 'Core files match WordPress.org', 'baltoro-secure-my-site' ), self::WARN, 5, (string) $core['error'], 'core_scan' );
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
			$out[]  = self::make( 'watch', __( 'Core files match WordPress.org', 'baltoro-secure-my-site' ), $status, 5, implode( ' ', $detail ), 'core_scan', $bad > 0 ? __( 'Reinstall WordPress from Dashboard > Updates, which replaces core files without touching your content. Then delete any files listed as not part of WordPress.', 'baltoro-secure-my-site' ) : '' );
		}

		$reviewed = MustUse::reviewed();
		$now      = MustUse::current();
		if ( null === $reviewed ) {
			$out[] = self::make( 'watch', __( 'Must-use plugins and drop-ins are reviewed', 'baltoro-secure-my-site' ), array() === $now ? self::PASS : self::WARN, 3, array() === $now ? '' : implode( ', ', array_keys( $now ) ), 'mu_review', __( 'These files run on every page and have no off switch. Check you know each one, then mark them as reviewed.', 'baltoro-secure-my-site' ) );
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
			$out[] = self::make( 'watch', __( 'No new must-use plugins or drop-ins', 'baltoro-secure-my-site' ), array() === $parts ? self::PASS : self::FAIL, 3, implode( ' ', $parts ), 'mu_review', __( 'Check each file. If you or a plugin you trust added it, mark the list as reviewed. If not, delete it and check the site for other changes.', 'baltoro-secure-my-site' ) );
		}
		return $out;
	}
}
