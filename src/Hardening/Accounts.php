<?php
/**
 * Locks the sign-up settings and limits application passwords by role.
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

use SWPH\Admin\Page;
use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * A common attack uses a plugin bug that can change any option: it turns on
 * "Anyone can register" and sets the default role to administrator, then signs
 * up. With the lock on, both options read back as the values they had when the
 * owner locked them, whatever is written to the database.
 */
final class Accounts implements Module {

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		if ( ! Settings::module_enabled( 'hardening' ) || Plugin::in_recovery_mode() ) {
			return;
		}
		if ( Settings::get( 'lock_registration', false ) ) {
			add_filter( 'option_users_can_register', array( $this, 'locked_registration' ), PHP_INT_MAX );
			add_filter( 'option_default_role', array( $this, 'locked_role' ), PHP_INT_MAX );
			add_action( 'admin_notices', array( $this, 'general_screen_note' ) );
		}
		$mode = self::app_password_mode();
		if ( 'off' === $mode ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false', PHP_INT_MAX );
		} elseif ( 'roles' === $mode ) {
			add_filter( 'wp_is_application_passwords_available_for_user', array( $this, 'app_passwords_for' ), PHP_INT_MAX, 2 );
		}
	}

	/**
	 * Setting defaults.
	 *
	 * @param array $defaults Defaults.
	 */
	public static function defaults( array $defaults ): array {
		return array_merge(
			$defaults,
			array(
				'lock_registration'   => false,
				'locked_can_register' => 0,
				'locked_default_role' => 'subscriber',
				'app_passwords'       => 'all',
				'app_passwords_roles' => array( 'administrator' ),
			)
		);
	}

	/**
	 * Lock the sign-up settings at their current values. Only a basic role can be locked in.
	 */
	public static function lock(): void {
		$role = (string) get_option( 'default_role', 'subscriber' );
		Settings::set( 'locked_can_register', (int) get_option( 'users_can_register', 0 ) ? 1 : 0 );
		Settings::set( 'locked_default_role', self::basic_role( $role ) ? $role : 'subscriber' );
		Settings::set( 'lock_registration', true );
	}

	/**
	 * Unlock, writing the locked values back to the database first. While locked,
	 * whatever a plugin bug wrote to the two options was hidden; without this, it
	 * would take effect the moment the owner unlocks.
	 */
	public static function unlock(): void {
		if ( Settings::get( 'lock_registration', false ) ) {
			// Our read filters would make update_option() think nothing changed.
			remove_all_filters( 'option_users_can_register', PHP_INT_MAX );
			remove_all_filters( 'option_default_role', PHP_INT_MAX );
			$role = (string) Settings::get( 'locked_default_role', 'subscriber' );
			update_option( 'users_can_register', (int) Settings::get( 'locked_can_register', 0 ) ? 1 : 0 );
			update_option( 'default_role', self::basic_role( $role ) ? $role : 'subscriber' );
		}
		Settings::set( 'lock_registration', false );
	}

	/**
	 * Whether a role has no more than a subscriber's powers.
	 *
	 * @param string $role Role name.
	 */
	public static function basic_role( string $role ): bool {
		if ( class_exists( 'SWPH_Gate_Enforcer', false ) ) {
			return \SWPH_Gate_Enforcer::basic_role( $role );
		}
		$object = get_role( $role );
		if ( ! $object ) {
			return false;
		}
		$extra = array_diff( array_keys( array_filter( (array) $object->capabilities ) ), array( 'read', 'level_0' ) );
		return array() === $extra;
	}

	/**
	 * Value of users_can_register while locked.
	 *
	 * @return int
	 */
	public function locked_registration() {
		return (int) Settings::get( 'locked_can_register', 0 );
	}

	/**
	 * Value of default_role while locked.
	 *
	 * @return string
	 */
	public function locked_role() {
		$role = (string) Settings::get( 'locked_default_role', 'subscriber' );
		return self::basic_role( $role ) ? $role : 'subscriber';
	}

	/**
	 * Explain on Settings > General why the two fields don't save.
	 */
	public function general_screen_note(): void {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || 'options-general' !== $screen->id || ! current_user_can( Page::capability() ) ) {
			return;
		}
		printf(
			'<div class="notice notice-info"><p>%s <a href="%s">%s</a></p></div>',
			esc_html__( 'Membership and New User Default Role are locked by the security plugin, so changes to them here are not used.', 'baltoro-secure-my-site' ),
			esc_url( admin_url( 'admin.php?page=' . Page::HARDENING ) . '#swph-accounts' ),
			esc_html__( 'Change the lock', 'baltoro-secure-my-site' )
		);
	}

	/**
	 * Application passwords setting: all (WordPress default), roles, or off.
	 */
	public static function app_password_mode(): string {
		$mode = (string) Settings::get( 'app_passwords', 'all' );
		return in_array( $mode, array( 'all', 'roles', 'off' ), true ) ? $mode : 'all';
	}

	/**
	 * Only the chosen roles may use application passwords.
	 *
	 * @param bool     $available Whether they are available.
	 * @param \WP_User $user      User.
	 */
	public function app_passwords_for( $available, $user ): bool {
		if ( ! $available || ! $user instanceof \WP_User ) {
			return false;
		}
		return self::role_allowed( (array) $user->roles, (array) Settings::get( 'app_passwords_roles', array() ) );
	}

	/**
	 * Whether any of a user's roles is in the allowed list.
	 *
	 * @param string[] $roles   User's roles.
	 * @param string[] $allowed Allowed roles.
	 */
	public static function role_allowed( array $roles, array $allowed ): bool {
		return array() !== array_intersect( array_map( 'strval', $roles ), array_map( 'strval', $allowed ) );
	}
}
