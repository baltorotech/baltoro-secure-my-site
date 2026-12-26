<?php
/**
 * One-click fixes, shared by the dashboard and the setup screen.
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

use SWPH\Scan\CoreFiles;
use SWPH\Scan\MustUse;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Each fix has an ID, a label, whether the setup screen ticks it by default, and
 * whether it can be used on this site. Applying one only changes our own
 * settings, except the .htaccess and debug fixes, which go through the safe
 * writer, the file permission fixes, and default_role, which is WordPress's own.
 */
final class Fixes {

	/**
	 * Every fix.
	 *
	 * @return array<string,array{label:string,recommended:bool,available:bool,writes:bool}>
	 */
	public static function all(): array {
		$https    = Config::https_ready();
		$htaccess = Htaccess::available();
		$fixes    = array(
			'firewall_on'         => array( __( 'Turn on the firewall: block SQL injection, script injection and file probes', 'baltoro-secure-my-site' ), true, \SWPH\Settings::module_enabled( 'firewall' ), false ),
			'malware_weekly'      => array( __( 'Scan your files for malware every week, starting now', 'baltoro-secure-my-site' ), true, \SWPH\Malware\Scan::visible(), false ),
			'xmlrpc_limited'      => array( __( 'Limit XML-RPC: block multicall and pingbacks, keep apps like Jetpack working', 'baltoro-secure-my-site' ), true, true, false ),
			'xmlrpc_off'          => array( __( 'Turn off XML-RPC completely', 'baltoro-secure-my-site' ), false, true, false ),
			'hide_rest_users'     => array( __( 'Hide the user list in the REST API from visitors', 'baltoro-secure-my-site' ), true, true, false ),
			'block_author_scans'  => array( __( 'Block author scans, author sitemaps and author names in embeds', 'baltoro-secure-my-site' ), true, true, false ),
			'disable_pingbacks'   => array( __( 'Turn off pingbacks and trackbacks', 'baltoro-secure-my-site' ), true, true, false ),
			'disable_file_editor' => array( __( 'Turn off the theme and plugin file editor', 'baltoro-secure-my-site' ), true, true, false ),
			'hide_errors'         => array( __( 'Hide PHP errors from visitors (adds WP_DEBUG_DISPLAY to wp-config.php)', 'baltoro-secure-my-site' ), true, Config::errors_shown(), true ),
			'force_ssl_admin'     => array( __( 'Use HTTPS for logins and the admin area', 'baltoro-secure-my-site' ), true, $https, false ),
			// Offered only where the check found a problem PHP can fix itself.
			'close_files'         => array( __( 'Stop everyone else on the server changing your files', 'baltoro-secure-my-site' ), true, Permissions::apply_here(), false ),
			'protect_config'      => array( __( 'Stop other accounts on the server reading wp-config.php', 'baltoro-secure-my-site' ), false, Permissions::apply_here(), true ),
			'protect_config_undo' => array( __( 'Put wp-config.php\'s old permissions back', 'baltoro-secure-my-site' ), false, Permissions::can_undo_config(), false ),
			'default_role'        => array( __( 'Give new sign-ups the Subscriber role', 'baltoro-secure-my-site' ), true, ! is_multisite() && Accounts::basic_role( 'subscriber' ), false ),
			'lock_registration'   => array( __( 'Lock the sign-up settings so a plugin bug can\'t open them', 'baltoro-secure-my-site' ), true, true, false ),
			// Never ticked for the admin: it asks an outside service.
			'leaked_passwords'    => array( __( 'Refuse passwords that have leaked in a data breach (asks Have I Been Pwned, sending only 5 characters of a hash, never the password)', 'baltoro-secure-my-site' ), false, Settings::module_enabled( 'leaked_passwords' ), false ),
			'app_passwords_limit' => array( __( 'Allow application passwords only for roles that already use them', 'baltoro-secure-my-site' ), false, true, false ),
			'header_basic'        => array( __( 'Send nosniff and Referrer-Policy headers, and hide X-Powered-By', 'baltoro-secure-my-site' ), true, true, false ),
			'header_frames'       => array( __( 'Stop other sites showing yours in a frame (clickjacking)', 'baltoro-secure-my-site' ), true, true, false ),
			'header_hsts'         => array( __( 'Tell browsers to always use HTTPS (HSTS, one year)', 'baltoro-secure-my-site' ), false, $https, false ),
			'mu_review'           => array( __( 'Mark the current must-use plugins and drop-ins as reviewed', 'baltoro-secure-my-site' ), false, true, false ),
			'core_scan'           => array( __( 'Check core files against WordPress.org now', 'baltoro-secure-my-site' ), false, true, false ),
			// Never ticked for the admin: updating a plugin is their call.
			'auto_update_self'    => array( AutoUpdates::label(), false, AutoUpdates::allowed() && AutoUpdates::can_change(), false ),
		);
		foreach ( Htaccess::labels() as $rule => $label ) {
			$fixes[ 'htaccess_' . $rule ] = array( $label, true, $htaccess, true );
		}
		$out = array();
		foreach ( $fixes as $id => $fix ) {
			$out[ $id ] = array(
				'label'       => $fix[0],
				'recommended' => $fix[1],
				'available'   => $fix[2],
				'writes'      => $fix[3],
			);
		}
		return $out;
	}

	/**
	 * Apply one fix.
	 *
	 * @param string $id Fix ID.
	 * @return true|\WP_Error
	 */
	public static function apply( string $id ) {
		$all = self::all();
		if ( ! isset( $all[ $id ] ) || ! $all[ $id ]['available'] ) {
			return new \WP_Error( 'swph_unknown_fix', __( 'That fix is not available on this site.', 'baltoro-secure-my-site' ) );
		}
		if ( 0 === strpos( $id, 'htaccess_' ) ) {
			return Htaccess::enable( substr( $id, 9 ) );
		}
		switch ( $id ) {
			case 'auto_update_self':
				AutoUpdates::set( true );
				return true;
			case 'xmlrpc_limited':
				if ( 'off' !== Exposure::xmlrpc_mode() ) {
					Settings::set( 'xmlrpc_mode', 'limited' );
				}
				return true;
			case 'malware_weekly':
				if ( ! \SWPH\Malware\Scan::visible() ) {
					return false;
				}
				Settings::set( 'malware_schedule', 'weekly' );
				if ( 'running' !== ( \SWPH\Malware\Scan::state()['status'] ?? '' ) ) {
					\SWPH\Malware\Scan::start( 'manual' );
				}
				return true;
			case 'firewall_on':
				return \SWPH\Firewall\SelfCheck::turn_on() ? true : new \WP_Error( 'swph_firewall_check', __( 'The firewall is watching, not blocking, because a test of your site didn\'t pass. The note at the top of this page says why.', 'baltoro-secure-my-site' ) );
			case 'close_files':
				return Permissions::close();
			case 'protect_config':
				return Permissions::protect_config();
			case 'protect_config_undo':
				return Permissions::undo_config();
			case 'default_role':
				update_option( 'default_role', 'subscriber' );
				return true;
			case 'leaked_passwords':
				\SWPH\Login\LeakedPasswords::turn_on();
				return true;
			case 'xmlrpc_off':
				Settings::set( 'xmlrpc_mode', 'off' );
				return true;
			case 'hide_errors':
				return Config::hide_errors();
			case 'lock_registration':
				Accounts::lock();
				return true;
			case 'app_passwords_limit':
				Settings::set( 'app_passwords_roles', self::roles_using_app_passwords() );
				Settings::set( 'app_passwords', 'roles' );
				return true;
			case 'header_basic':
				Settings::set( 'header_nosniff', true );
				Settings::set( 'header_referrer', true );
				Settings::set( 'header_powered_by', true );
				return true;
			case 'mu_review':
				MustUse::review();
				return true;
			case 'core_scan':
				$result = CoreFiles::run();
				return isset( $result['error'] ) ? new \WP_Error( 'swph_core_scan', (string) $result['error'] ) : true;
			default:
				Settings::set( $id, true );
				return true;
		}
	}

	/**
	 * Roles of accounts that have at least one application password.
	 *
	 * @return string[]
	 */
	public static function roles_using_app_passwords(): array {
		$users = get_users(
			array(
				'meta_key'     => '_application_passwords', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Runs only when the owner presses the fix.
				'meta_compare' => 'EXISTS',
				'fields'       => 'all',
				'number'       => 500,
			)
		);
		$roles = array();
		foreach ( $users as $user ) {
			if ( $user instanceof \WP_User && class_exists( 'WP_Application_Passwords' ) && array() !== \WP_Application_Passwords::get_user_application_passwords( $user->ID ) ) {
				$roles = array_merge( $roles, (array) $user->roles );
			}
		}
		return array_values( array_unique( array_map( 'strval', $roles ) ) );
	}
}
