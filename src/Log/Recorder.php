<?php
/**
 * Records security events into the activity log.
 *
 * @package SWPH
 */

namespace SWPH\Log;

use SWPH\Alerts\Events as Alerts;
use SWPH\Firewall\SelfCheck;
use SWPH\Module;
use SWPH\Request;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Listens for logins, user and role changes, plugin and theme changes, the
 * plugin's own security events, and settings changes, and writes each one to
 * the log. Upkeep removes old events. There is no switch: an intruder would use
 * it first.
 */
final class Recorder implements Module {

	/**
	 * Whether WordPress is creating a user right now. It sets the new user's
	 * role before user_register fires, and user.created already covers that.
	 *
	 * @var bool
	 */
	private static $creating = false;

	/**
	 * Most failed-login rows kept per address in one window.
	 */
	const FAIL_LIMIT = 20;

	/**
	 * Failed-login window, in seconds.
	 */
	const FAIL_WINDOW = 300;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		Store::maybe_install();
		// Loaded now: when an older version is uploaded over this one, its file is
		// gone by the time that is logged.
		class_exists( Events::class );

		// Logins.
		add_action( 'wp_login', array( $this, 'login' ), 10, 2 );
		add_action( 'wp_login_failed', array( $this, 'login_failed' ), 10, 2 );
		add_action( 'wp_logout', array( $this, 'logout' ) );
		add_action( 'after_password_reset', array( $this, 'password_reset' ) );

		// Users and roles.
		add_filter( 'wp_pre_insert_user_data', array( $this, 'inserting' ), 10, 2 );
		add_action( 'user_register', array( $this, 'user_created' ) );
		add_action( 'deleted_user', array( $this, 'user_deleted' ), 10, 3 );
		add_action( 'set_user_role', array( $this, 'role_changed' ), 10, 3 );
		add_action( 'add_user_role', array( $this, 'role_added' ), 10, 2 );
		add_action( 'remove_user_role', array( $this, 'role_removed' ), 10, 2 );
		add_action( 'granted_super_admin', array( $this, 'super_added' ) );
		add_action( 'revoked_super_admin', array( $this, 'super_removed' ) );
		add_action( 'profile_update', array( $this, 'profile_updated' ), 10, 2 );

		// Plugins, themes and core.
		add_action( 'activated_plugin', array( $this, 'plugin_activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( $this, 'plugin_deactivated' ), 10, 2 );
		add_action( 'deleted_plugin', array( $this, 'plugin_deleted' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( $this, 'upgraded' ), 10, 2 );
		add_action( 'switch_theme', array( $this, 'theme_switched' ) );
		add_action( '_core_updated_successfully', array( $this, 'core_updated' ) );

		// This plugin's own events.
		add_action( 'swph_lockout', array( $this, 'lockout' ), 10, 4 );
		add_action( 'swph_2fa_passed', array( $this, 'twofa_passed' ), 10, 2 );
		add_action( 'swph_2fa_totp_changed', array( $this, 'twofa_changed' ) );
		add_action( 'swph_2fa_reset', array( $this, 'twofa_reset' ), 10, 2 );
		add_action( 'swph_gate_armed', array( $this, 'gate_armed' ) );
		add_action( 'swph_gate_decision', array( $this, 'gate_decision' ), 10, 3 );
		add_action( 'swph_config_changed', array( $this, 'config_changed' ), 10, 2 );
		add_action( 'swph_settings_reset', array( $this, 'settings_reset' ) );
		add_action( 'update_option_swph_settings', array( $this, 'settings_changed' ), 10, 2 );
		add_action( 'update_site_option_swph_settings', array( $this, 'site_settings_changed' ), 10, 3 );
		add_action( 'add_option_swph_settings', array( $this, 'settings_added' ), 10, 2 );
		if ( is_multisite() ) {
			add_action( 'add_site_option_swph_settings', array( $this, 'settings_added' ), 10, 2 );
		}
	}

	/**
	 * Write one event.
	 *
	 * @param string              $event       Event code, "group.action".
	 * @param string              $severity    info, warning or critical.
	 * @param array<string,mixed> $fields      user_id, user_login, object_type, object_id, context, privileged.
	 */
	public static function record( string $event, string $severity, array $fields = array() ): void {
		// Not when the caller says who it was: WordPress may still be working out
		// who is signed in, and asking would start that again.
		$known = isset( $fields['user_id'], $fields['user_login'] );
		$actor = $known ? null : wp_get_current_user();
		$row   = array(
			'event'       => $event,
			'severity'    => $severity,
			'time'        => time(),
			'site_id'     => get_current_blog_id(),
			'user_id'     => (int) ( $fields['user_id'] ?? ( $actor ? $actor->ID : 0 ) ),
			'user_login'  => (string) ( $fields['user_login'] ?? ( $actor ? $actor->user_login : '' ) ),
			'ip'          => self::ip(),
			'object_type' => (string) ( $fields['object_type'] ?? '' ),
			'object_id'   => (string) ( $fields['object_id'] ?? '' ),
			'context'     => self::clean( (array) ( $fields['context'] ?? array() ) ),
			'privileged'  => ! empty( $fields['privileged'] ) || ( $actor instanceof \WP_User && $actor->exists() && self::privileged( $actor ) ),
		);
		if ( wp_doing_cron() ) {
			$row['context']['via'] = 'cron';
		} elseif ( defined( 'WP_CLI' ) && WP_CLI ) {
			$row['context']['via'] = 'cli';
		}
		$row['id'] = Store::add( $row );
		// Keep the row cap between daily runs too.
		if ( $row['id'] > 0 && 0 === $row['id'] % 1000 ) {
			Store::cap();
		}
		if ( $row['id'] > 0 ) {
			/**
			 * Fires after an event is written to the activity log.
			 *
			 * @param array<string,mixed> $row The stored event.
			 */
			do_action( 'swph_log_event', $row );
		}
	}

	/**
	 * The visitor's address, or '' outside a web request.
	 */
	public static function ip(): string {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || ! isset( $_SERVER['REMOTE_ADDR'] ) ) {
			return '';
		}
		$ip = Request::ip();
		return '0.0.0.0' === $ip ? '' : $ip;
	}

	/**
	 * Keep context to short plain strings, numbers and booleans.
	 *
	 * @param array<string,mixed> $context Raw context.
	 * @return array<string,mixed>
	 */
	private static function clean( array $context ): array {
		$out = array();
		foreach ( $context as $key => $value ) {
			$key = sanitize_key( (string) $key );
			if ( '' === $key || count( $out ) >= 20 ) {
				continue;
			}
			if ( is_bool( $value ) || is_int( $value ) ) {
				$out[ $key ] = $value;
			} elseif ( is_scalar( $value ) ) {
				$out[ $key ] = mb_substr( sanitize_text_field( (string) $value ), 0, 200 );
			} elseif ( is_array( $value ) ) {
				$out[ $key ] = mb_substr( sanitize_text_field( implode( ', ', array_map( 'strval', array_filter( $value, 'is_scalar' ) ) ) ), 0, 200 );
			}
		}
		return $out;
	}

	/**
	 * Fields for a user the event is about.
	 *
	 * @param int $user_id User id.
	 * @return array<string,mixed>
	 */
	public static function about( int $user_id ): array {
		$user = get_userdata( $user_id );
		return array(
			'object_type' => 'user',
			'object_id'   => (string) $user_id,
			'context'     => array( 'target' => $user ? $user->user_login : '' ),
		);
	}

	/**
	 * Successful login.
	 *
	 * @param string   $login User login.
	 * @param \WP_User $user  User.
	 */
	public function login( $login, $user ): void {
		if ( ! $user instanceof \WP_User ) {
			return;
		}
		self::record(
			'login.success',
			'info',
			array(
				'user_id'    => $user->ID,
				'user_login' => $user->user_login,
				'context'    => array( 'roles' => $user->roles ),
				'privileged' => self::privileged( $user ),
			)
		);
	}

	/**
	 * Whether an account can manage the site or its users.
	 *
	 * @param \WP_User $user User.
	 */
	public static function privileged( \WP_User $user ): bool {
		// Where anyone can open a site, anyone can be an administrator of one.
		if ( is_multisite() && in_array( get_site_option( 'registration' ), array( 'all', 'blog' ), true ) ) {
			return is_super_admin( $user->ID );
		}
		return $user->has_cap( 'manage_options' ) || $user->has_cap( 'edit_users' );
	}

	/**
	 * Failed login. Attempts refused during a lockout are
	 * skipped (login.lockout covers them), and each address gets at most
	 * FAIL_LIMIT rows per FAIL_WINDOW so a flood can't fill the table. A name
	 * that matches no account is never stored: people often type their
	 * password there. A short keyed hash lets repeats still be grouped.
	 *
	 * @param string $username Name typed.
	 * @param mixed  $error    Why it failed (WP 5.4+).
	 */
	public function login_failed( $username, $error = null ): void {
		self::failure( 'login.failed', (string) $username, $error );
	}

	/**
	 * Record a refused login or application password, within the limit both
	 * share.
	 *
	 * @param string $event login.failed or login.app_password_failed.
	 * @param string $typed Name typed.
	 * @param mixed  $error Why it failed.
	 */
	public static function failure( string $event, string $typed, $error = null ): void {
		if ( $error instanceof \WP_Error && in_array( 'swph_locked_out', $error->get_error_codes(), true ) ) {
			return;
		}
		$ip  = self::ip();
		$key = 'swph_lf_' . md5( '' !== $ip ? Request::limit_key( $ip ) : 'none' );
		$now = time();
		$run = get_site_transient( $key );
		// The window doesn't move, or one slow guess every few minutes would never be logged again.
		if ( ! is_array( $run ) || (int) ( $run['start'] ?? 0 ) <= $now - self::FAIL_WINDOW ) {
			$run = array(
				'start' => $now,
				'count' => 0,
			);
		}
		$n            = (int) $run['count'] + 1;
		$run['count'] = $n;
		set_site_transient( $key, $run, max( 1, (int) $run['start'] + self::FAIL_WINDOW - $now ) );
		if ( $n > self::FAIL_LIMIT + 1 ) {
			return;
		}
		if ( self::FAIL_LIMIT + 1 === $n ) {
			self::record(
				'login.flood',
				'warning',
				array(
					'user_id'    => 0,
					'user_login' => '',
					'context'    => array( 'minutes' => (int) ( self::FAIL_WINDOW / 60 ) ),
				)
			);
			return;
		}
		$user = get_user_by( 'login', $typed );
		if ( ! $user && is_email( $typed ) ) {
			$user = get_user_by( 'email', $typed );
		}
		$context = array( 'known_user' => (bool) $user );
		if ( ! $user && '' !== $typed ) {
			$context['name_hash'] = substr( hash_hmac( 'sha256', strtolower( $typed ), wp_salt( 'auth' ) ), 0, 12 );
		}
		self::record(
			$event,
			'warning',
			array(
				'user_id'    => $user ? $user->ID : 0,
				'user_login' => $user ? $user->user_login : '',
				'context'    => $context,
			)
		);
	}

	/**
	 * Logout.
	 *
	 * @param int $user_id User id.
	 */
	public function logout( $user_id = 0 ): void {
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return;
		}
		self::record(
			'login.logout',
			'info',
			array(
				'user_id'    => $user->ID,
				'user_login' => $user->user_login,
			)
		);
	}

	/**
	 * Password reset by email link.
	 *
	 * @param \WP_User $user User.
	 */
	public function password_reset( $user ): void {
		if ( ! $user instanceof \WP_User ) {
			return;
		}
		self::record(
			'user.password_reset',
			'warning',
			array(
				'user_id'     => $user->ID,
				'user_login'  => $user->user_login,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
			)
		);
	}

	/**
	 * Note that a new user is being created (not an update).
	 *
	 * @param mixed $data   User data, passed through.
	 * @param bool  $update Whether an existing user is being updated.
	 * @return mixed
	 */
	public function inserting( $data, $update = false ) {
		self::$creating = ! $update;
		return $data;
	}

	/**
	 * New user.
	 *
	 * @param int $user_id User id.
	 */
	public function user_created( $user_id ): void {
		self::$creating             = false;
		$fields                     = self::about( (int) $user_id );
		$user                       = get_userdata( (int) $user_id );
		$fields['context']['roles'] = $user ? $user->roles : array();
		$roles                      = $fields['context']['roles'];
		$severity                   = 'warning';
		if ( in_array( 'administrator', $roles, true ) ) {
			$severity = 'critical';
		} elseif ( $user && ! $user->has_cap( 'edit_posts' ) ) {
			$severity = 'info';
		}
		self::record( 'user.created', $severity, $fields );
	}

	/**
	 * User deleted.
	 *
	 * @param int           $user_id  User id.
	 * @param int|null      $reassign Who got their posts.
	 * @param \WP_User|null $user     The deleted user (WP 5.5+).
	 */
	public function user_deleted( $user_id, $reassign = null, $user = null ): void {
		self::record(
			'user.deleted',
			'critical',
			array(
				'object_type' => 'user',
				'object_id'   => (string) (int) $user_id,
				'context'     => array(
					'target'     => $user instanceof \WP_User ? $user->user_login : '',
					'roles'      => $user instanceof \WP_User ? $user->roles : array(),
					// Lets a later erasure request by email find these rows.
					'email_hash' => $user instanceof \WP_User ? Store::email_hash( $user->user_email ) : '',
				),
			)
		);
	}

	/**
	 * Role changed. Not logged while a user is being created (user.created covers it).
	 *
	 * @param int      $user_id   User id.
	 * @param string   $role      New role.
	 * @param string[] $old_roles Roles before.
	 */
	public function role_changed( $user_id, $role, $old_roles = array() ): void {
		if ( self::$creating && empty( $old_roles ) ) {
			return;
		}
		$fields                         = self::about( (int) $user_id );
		$fields['context']['role']      = (string) $role;
		$fields['context']['old_roles'] = (array) $old_roles;
		self::record( 'user.role_changed', 'administrator' === $role ? 'critical' : 'warning', $fields );
	}

	/**
	 * A role was given on top of the others. WP_User::set_role() fires the same
	 * action; role_changed() covers that.
	 *
	 * @param int    $user_id User id.
	 * @param string $role    Role.
	 */
	public function role_added( $user_id, $role ): void {
		if ( self::setting_role() ) {
			return;
		}
		$fields                    = self::about( (int) $user_id );
		$fields['context']['role'] = (string) $role;
		self::record( 'user.role_added', 'administrator' === $role ? 'critical' : 'warning', $fields );
	}

	/**
	 * One of a user's roles was taken away.
	 *
	 * @param int    $user_id User id.
	 * @param string $role    Role.
	 */
	public function role_removed( $user_id, $role ): void {
		if ( self::setting_role() ) {
			return;
		}
		$fields                            = self::about( (int) $user_id );
		$fields['context']['removed_role'] = (string) $role;
		self::record( 'user.role_removed', 'warning', $fields );
	}

	/**
	 * Whether WP_User::set_role() is running. Nothing else tells it apart from
	 * add_role() and remove_role(), and guessing could hide a new administrator.
	 */
	private static function setting_role(): bool {
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Role changes are rare; no arguments are collected.
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 8 ) as $call ) {
			if ( 'WP_User' === ( $call['class'] ?? '' ) ) {
				return 'set_role' === $call['function'];
			}
		}
		return false;
	}

	/**
	 * Someone became a network administrator.
	 *
	 * @param int $user_id User id.
	 */
	public function super_added( $user_id ): void {
		self::record( 'user.super_added', 'critical', self::about( (int) $user_id ) );
	}

	/**
	 * Someone stopped being a network administrator.
	 *
	 * @param int $user_id User id.
	 */
	public function super_removed( $user_id ): void {
		self::record( 'user.super_removed', 'critical', self::about( (int) $user_id ) );
	}

	/**
	 * Profile saved: log a password or email change.
	 *
	 * @param int      $user_id  User id.
	 * @param \WP_User $old_user User before the change.
	 */
	public function profile_updated( $user_id, $old_user = null ): void {
		$user = get_userdata( (int) $user_id );
		if ( ! $user || ! $old_user instanceof \WP_User ) {
			return;
		}
		if ( $user->user_pass !== $old_user->user_pass ) {
			self::record( 'user.password_changed', 'warning', self::about( (int) $user_id ) );
		}
		if ( $user->user_email !== $old_user->user_email ) {
			self::record( 'user.email_changed', 'warning', self::about( (int) $user_id ) );
		}
	}

	/**
	 * Plugin details for an event.
	 *
	 * @param string $plugin  Plugin file.
	 * @param bool   $network Network-wide.
	 * @return array<string,mixed>
	 */
	private static function plugin( string $plugin, bool $network = false ): array {
		$name = $plugin;
		$path = WP_PLUGIN_DIR . '/' . $plugin;
		if ( function_exists( 'get_plugin_data' ) && is_readable( $path ) ) {
			$data = get_plugin_data( $path, false, false );
			$name = '' !== (string) ( $data['Name'] ?? '' ) ? (string) $data['Name'] : $plugin;
		}
		return array(
			'object_type' => 'plugin',
			'object_id'   => $plugin,
			'context'     => array(
				'name'    => $name,
				'network' => $network,
			),
		);
	}

	/**
	 * Plugin activated.
	 *
	 * @param string $plugin  Plugin file.
	 * @param bool   $network Network-wide.
	 */
	public function plugin_activated( $plugin, $network = false ): void {
		self::record( 'plugin.activated', 'warning', self::plugin( (string) $plugin, (bool) $network ) );
	}

	/**
	 * Plugin deactivated.
	 *
	 * @param string $plugin  Plugin file.
	 * @param bool   $network Network-wide.
	 */
	public function plugin_deactivated( $plugin, $network = false ): void {
		self::record( 'plugin.deactivated', 'warning', self::plugin( (string) $plugin, (bool) $network ) );
	}

	/**
	 * Plugin deleted.
	 *
	 * @param string $plugin  Plugin file.
	 * @param bool   $deleted Whether it worked.
	 */
	public function plugin_deleted( $plugin, $deleted = true ): void {
		if ( $deleted ) {
			self::record( 'plugin.deleted', 'warning', self::plugin( (string) $plugin ) );
		}
	}

	/**
	 * Plugins, themes or core installed or updated.
	 *
	 * @param mixed               $upgrader Upgrader.
	 * @param array<string,mixed> $extra    What happened.
	 */
	public function upgraded( $upgrader, $extra = array() ): void {
		$type   = (string) ( $extra['type'] ?? '' );
		$action = 'install' === ( $extra['action'] ?? '' ) ? 'installed' : 'updated';
		if ( 'plugin' === $type ) {
			$items = isset( $extra['plugins'] ) ? (array) $extra['plugins'] : array( (string) ( $extra['plugin'] ?? '' ) );
			if ( 'installed' === $action && is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ) {
				$items = array( (string) $upgrader->plugin_info() );
			}
			foreach ( array_filter( $items ) as $plugin ) {
				self::record( 'plugin.' . $action, 'warning', self::plugin( (string) $plugin ) );
			}
		} elseif ( 'theme' === $type ) {
			$items = isset( $extra['themes'] ) ? (array) $extra['themes'] : array( (string) ( $extra['theme'] ?? '' ) );
			// WordPress doesn't say which theme was installed, only the upgrader knows.
			if ( 'installed' === $action && is_object( $upgrader ) && method_exists( $upgrader, 'theme_info' ) ) {
				$theme = $upgrader->theme_info();
				$items = array( $theme instanceof \WP_Theme ? $theme->get_stylesheet() : '' );
			}
			foreach ( array_filter( $items ) as $theme ) {
				self::record(
					'theme.' . $action,
					'warning',
					array(
						'object_type' => 'theme',
						'object_id'   => (string) $theme,
					)
				);
			}
		}
	}

	/**
	 * Theme switched.
	 *
	 * @param string $name New theme name.
	 */
	public function theme_switched( $name ): void {
		self::record(
			'theme.switched',
			'warning',
			array(
				'object_type' => 'theme',
				'object_id'   => get_stylesheet(),
				'context'     => array( 'name' => (string) $name ),
			)
		);
	}

	/**
	 * WordPress updated.
	 *
	 * @param string $version New version.
	 */
	public function core_updated( $version ): void {
		self::record(
			'core.updated',
			'info',
			array(
				'object_type' => 'core',
				'object_id'   => (string) $version,
			)
		);
	}

	/**
	 * Login protection locked out an address or a user.
	 *
	 * @param string $kind   What was locked.
	 * @param int    $length Seconds.
	 * @param string $reason Why.
	 * @param string $ip     Address.
	 */
	public function lockout( $kind, $length = 0, $reason = '', $ip = '' ): void {
		self::record(
			'login.lockout',
			'warning',
			array(
				'user_id'    => 0,
				'user_login' => '',
				'context'    => array(
					'kind'    => (string) $kind,
					'minutes' => (int) round( (int) $length / 60 ),
					'reason'  => (string) $reason,
				),
			)
		);
	}

	/**
	 * Two-factor check passed.
	 *
	 * @param \WP_User $user   User.
	 * @param string   $method Method.
	 */
	public function twofa_passed( $user, $method = '' ): void {
		if ( ! $user instanceof \WP_User ) {
			return;
		}
		self::record(
			'2fa.passed',
			'info',
			array(
				'user_id'    => $user->ID,
				'user_login' => $user->user_login,
				'context'    => array( 'method' => (string) $method ),
			)
		);
	}

	/**
	 * Authenticator app set up or removed.
	 *
	 * @param int $user_id User id.
	 */
	public function twofa_changed( $user_id ): void {
		self::record( '2fa.changed', 'warning', self::about( (int) $user_id ) );
	}

	/**
	 * Someone reset another user's two-factor.
	 *
	 * @param int $user_id User id.
	 * @param int $by      Who reset it.
	 */
	public function twofa_reset( $user_id, $by = 0 ): void {
		self::record( '2fa.reset', 'critical', self::about( (int) $user_id ) );
	}

	/**
	 * The approvals gate was turned on.
	 *
	 * @param int $owner_id Owner's user id.
	 */
	public function gate_armed( $owner_id ): void {
		self::record( 'approval.armed', 'warning', self::about( (int) $owner_id ) );
	}

	/**
	 * The owner approved or refused an administrator.
	 *
	 * @param int    $user_id  User decided on (0 for a role rule).
	 * @param string $decision Decision.
	 * @param int    $by       Owner's user id.
	 */
	public function gate_decision( $user_id, $decision = '', $by = 0 ): void {
		$fields                        = self::about( (int) $user_id );
		$fields['context']['decision'] = (string) $decision;
		self::record( 'approval.decision', 'warning', $fields );
	}

	/**
	 * The plugin wrote to wp-config.php or .htaccess.
	 *
	 * @param string $type What changed.
	 * @param string $path File.
	 */
	public function config_changed( $type, $path = '' ): void {
		self::record(
			'config.changed',
			'warning',
			array(
				'object_type' => 'file',
				'object_id'   => basename( (string) $path ),
				'context'     => array( 'type' => (string) $type ),
			)
		);
	}

	/**
	 * Settings reset to defaults.
	 */
	public function settings_reset(): void {
		self::record( 'settings.reset', 'critical' );
	}

	/**
	 * Settings saved (single site).
	 *
	 * @param mixed $before Before.
	 * @param mixed $after  After.
	 */
	public function settings_changed( $before, $after ): void {
		$this->settings_diff( $before, $after );
	}

	/**
	 * Settings saved (network).
	 *
	 * @param string $option Option name.
	 * @param mixed  $after  After.
	 * @param mixed  $before Before.
	 */
	public function site_settings_changed( $option, $after, $before ): void {
		$this->settings_diff( $before, $after );
	}

	/**
	 * Settings saved for the first time.
	 *
	 * @param string $option Option name.
	 * @param mixed  $after  Saved settings.
	 */
	public function settings_added( $option, $after ): void {
		$this->settings_diff( array(), $after );
	}

	/**
	 * Log which settings changed (names only, never values: some are secrets).
	 *
	 * @param mixed $before Before.
	 * @param mixed $after  After.
	 */
	private function settings_diff( $before, $after ): void {
		$old     = is_array( $before ) ? $before : array();
		$new     = is_array( $after ) ? $after : array();
		$changed = array();
		foreach ( array_unique( array_merge( array_keys( $old ), array_keys( $new ) ) ) as $key ) {
			if ( ( $old[ $key ] ?? null ) !== ( $new[ $key ] ?? null ) ) {
				$changed[] = (string) $key;
			}
		}
		if ( ! $changed ) {
			return;
		}
		$weakened = array_unique( Alerts::switched_off( $old, $new, Settings::defaults() ) );
		if ( SelfCheck::undoing() ) {
			$weakened = array_diff( $weakened, array( 'firewall_mode' ) );
		}
		$context = array(
			'weakened' => $weakened,
			'keys'     => array_slice( array_diff( $changed, $weakened ), 0, 30 ),
		);
		self::record(
			'settings.changed',
			$weakened ? 'critical' : 'warning',
			array(
				'object_type' => 'settings',
				'context'     => $context,
			)
		);
	}
}
