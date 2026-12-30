<?php
/**
 * Owner approval for new admins and role upgrades.
 *
 * @package SWPH
 */

namespace SWPH\Gate;

use SWPH\Admin\Help;
use SWPH\Admin\Page;
use SWPH\ConfigWriter;
use SWPH\Module;
use SWPH\Plugin;
use SWPH\Settings;
use SWPH\TwoFactor\Account;
use SWPH\TwoFactor\BackupCodes;

defined( 'ABSPATH' ) || exit;

/**
 * Admin side of the approval gate. Enforcement lives in mu-plugin/gate/swph-gate.php,
 * which this module loads and also installs as a must-use plugin.
 *
 * - Turning approvals on needs the owner's authenticator code. It writes a signing
 *   key to wp-config.php, installs the must-use plugin and approves the existing
 *   accounts the owner ticks.
 * - Any later account or role change with more than subscriber powers is held
 *   until the owner approves it on the Approvals page with a fresh authenticator
 *   or backup code, within a recent login. Emails only point to that page.
 */
final class Gate implements Module {

	const SLUG        = 'swph-approvals';
	const RECENT      = 12 * HOUR_IN_SECONDS;
	const MU_FILE     = 'swph-gate.php';
	const QUEUE       = 'swph_gate_notified';
	const ROLE_FILTER = 'swph_gate_list_roles';

	/**
	 * Accounts changed in this request, for one notification email.
	 *
	 * @var int[]
	 */
	private $changed = array();

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		// Multisite needs per-site approvals and network-level owners; not yet supported.
		if ( is_multisite() ) {
			return;
		}
		if ( ! class_exists( 'SWPH_Gate_Enforcer', false ) ) {
			require_once SWPH_DIR . 'mu-plugin/gate/swph-gate.php';
		}
		// Once on, the gate can't be switched off from settings, which live in the
		// database: the must-use plugin would keep enforcing with no page to approve from.
		if ( ! Settings::module_enabled( 'gate' ) && ! \SWPH_Gate_Enforcer::armed() ) {
			return;
		}
		add_action( Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( $this, 'menu' ), 20 );
		add_action( 'admin_post_swph_gate_arm', array( $this, 'handle_arm' ) );
		add_action( 'admin_post_swph_gate_decide', array( $this, 'handle_decide' ) );
		add_action( 'admin_notices', array( $this, 'notices' ) );
		add_action( 'network_admin_notices', array( $this, 'notices' ) );
		add_action( 'admin_init', array( $this, 'refresh_mu_plugin' ) );
		add_filter( 'option_default_role', array( $this, 'default_role' ) );
		foreach ( array( 'user_register', 'set_user_role', 'add_user_role', 'grant_super_admin', 'after_password_reset' ) as $hook ) {
			add_action( $hook, array( $this, 'note_change' ), 10, 1 );
		}
		add_action( 'profile_update', array( $this, 'resign_after_update' ), 5, 2 );
		add_action( 'swph_2fa_passed', array( $this, 'resign_after_login' ), 10, 2 );
		add_action( 'swph_2fa_totp_changing', array( $this, 'before_totp_change' ) );
		add_action( 'swph_2fa_totp_changed', array( $this, 'after_totp_change' ) );
		add_action( 'wp_set_password', array( $this, 'resign_after_rehash' ), 10, 3 );
		add_action( 'deleted_user', array( $this, 'forget_user' ) );
		add_action( 'remove_user_from_blog', array( $this, 'forget_user' ) );
		add_action( 'added_user_meta', array( $this, 'note_meta' ), 10, 3 );
		add_action( 'updated_user_meta', array( $this, 'note_meta' ), 10, 3 );
		add_action( 'shutdown', array( $this, 'send_notice' ) );
	}

	/**
	 * Setting defaults.
	 *
	 * @param array $defaults Defaults.
	 */
	public static function defaults( array $defaults ): array {
		return array_merge( $defaults, array( 'module_gate' => true ) );
	}

	/**
	 * Add the Approvals page under Security.
	 */
	public function menu(): void {
		add_submenu_page( Page::SLUG, __( 'Approvals', 'baltoro-secure-my-site' ), __( 'Approvals', 'baltoro-secure-my-site' ), Page::capability(), self::SLUG, array( $this, 'render' ) );
	}

	/**
	 * New sign-ups can't be given a role with more than subscriber powers while
	 * approvals are on, so open registration can't hand out powers.
	 *
	 * @param mixed $role Stored default role.
	 * @return mixed
	 */
	public function default_role( $role ) {
		if ( \SWPH_Gate_Enforcer::armed() && is_string( $role ) && ! \SWPH_Gate_Enforcer::basic_role( $role ) ) {
			return 'subscriber';
		}
		return $role;
	}

	/**
	 * Keep approvals valid across changes the owner or the account itself makes
	 * while logged in, such as a new password or email address. Changes made any
	 * other way, including straight in the database, break the signature.
	 *
	 * @param int      $user_id  User ID.
	 * @param \WP_User $old_user Account before the change.
	 */
	public function resign_after_update( $user_id, $old_user = null ): void {
		if ( ! $old_user instanceof \WP_User || ! \SWPH_Gate_Enforcer::armed() ) {
			return;
		}
		$current = get_current_user_id();
		$owner   = \SWPH_Gate_Enforcer::owner_id();
		$state   = \SWPH_Gate_Enforcer::state();
		// The owner as they were before this change, if the change is theirs.
		$owner_before = $owner && $current === $owner && ( $old_user->ID === $owner ? hash_equals( \SWPH_Gate_Enforcer::owner_sig( $old_user ), (string) ( $state['owner_sig'] ?? '' ) ) : \SWPH_Gate_Enforcer::owner() === $owner );
		if ( $current !== (int) $user_id && ! $owner_before ) {
			return;
		}
		\SWPH_Gate_Enforcer::flush();
		$after = get_userdata( (int) $user_id );
		if ( $after instanceof \WP_User ) {
			$this->resign( $old_user, $after, $owner_before || $current === (int) $user_id );
		}
	}

	/**
	 * After a login with an authenticator code, renew the account's approval if
	 * only its password hash or email changed, such as after a password reset or
	 * WordPress upgrading the hash. The authenticator secret is encrypted with the
	 * key in wp-config.php, so a database-only attacker can't do this step.
	 *
	 * @param \WP_User $user   User.
	 * @param string   $method Method used.
	 */
	public function resign_after_login( $user, $method = '' ): void {
		if ( 'totp' !== $method || ! $user instanceof \WP_User || ! \SWPH_Gate_Enforcer::armed() ) {
			return;
		}
		$this->resign( null, $user, true );
	}

	/**
	 * WordPress upgrades a password's hash when its owner logs in with it. That
	 * happens inside the password check, so the password is known to be right:
	 * renew the approval if the old one was valid.
	 *
	 * @param string   $password Password.
	 * @param int      $user_id  User ID.
	 * @param \WP_User $old_user Account before.
	 */
	public function resign_after_rehash( $password, $user_id = 0, $old_user = null ): void {
		if ( ! doing_filter( 'authenticate' ) || ! $old_user instanceof \WP_User || ! \SWPH_Gate_Enforcer::armed() ) {
			return;
		}
		// Only a genuine upgrade: the new password is the one the old hash held.
		if ( ! is_string( $password ) || ! wp_check_password( $password, (string) $old_user->user_pass, (int) $user_id ) ) {
			return;
		}
		\SWPH_Gate_Enforcer::flush();
		$after = get_userdata( (int) $user_id );
		if ( $after instanceof \WP_User ) {
			$this->resign( $old_user, $after, true );
		}
	}

	/**
	 * Renew the owner signature and the account's approval for a changed identity,
	 * as long as its powers are the ones approved.
	 *
	 * @param \WP_User|null $old     Account before, to check the old signature, or null to trust the record.
	 * @param \WP_User      $after   Account now.
	 * @param bool          $trusted Whether this change may renew signatures.
	 */
	private function resign( ?\WP_User $old, \WP_User $after, bool $trusted ): void {
		if ( ! $trusted ) {
			return;
		}
		$state   = \SWPH_Gate_Enforcer::state();
		$changed = false;
		if ( \SWPH_Gate_Enforcer::owner_id() === $after->ID && ( null === $old ? hash_equals( \SWPH_Gate_Enforcer::owner_id_sig( $after, self::totp_tag( $after->ID ) ), (string) ( $state['owner_id_sig'] ?? '' ) ) : hash_equals( \SWPH_Gate_Enforcer::owner_sig( $old ), (string) ( $state['owner_sig'] ?? '' ) ) ) ) {
			$state['owner_sig'] = \SWPH_Gate_Enforcer::owner_sig( $after );
			$changed            = true;
		}
		$key    = \SWPH_Gate_Enforcer::record_key( $after->ID );
		$record = $state['users'][ $key ] ?? null;
		$fp     = \SWPH_Gate_Enforcer::fingerprint( $after );
		if ( is_array( $record ) && '' !== $fp && ( $record['fp'] ?? '' ) === $fp && ( null === $old ? hash_equals( \SWPH_Gate_Enforcer::approval_id_sig( $after, $fp, self::totp_tag( $after->ID ) ), (string) ( $record['id_sig'] ?? '' ) ) : hash_equals( \SWPH_Gate_Enforcer::approval_sig( $old, $fp ), (string) ( $record['sig'] ?? '' ) ) ) ) {
			$state['users'][ $key ]['sig'] = \SWPH_Gate_Enforcer::approval_sig( $after, $fp );
			$changed                       = true;
		}
		if ( $changed ) {
			update_site_option( \SWPH_Gate_Enforcer::OPTION, $state );
			\SWPH_Gate_Enforcer::flush();
		}
	}

	/**
	 * Tag for an account's authenticator secret, or "none".
	 *
	 * @param int $user_id User ID.
	 */
	public static function totp_tag( int $user_id ): string {
		$secret = Account::totp_secret( $user_id );
		return null === $secret ? 'none' : hash_hmac( 'sha256', 'totp-tag|' . $user_id . '|' . $secret, \SWPH_Gate_Enforcer::key() );
	}

	/**
	 * Whose signatures may follow the authenticator change about to happen. Only
	 * accounts whose full signature holds right now, before the change.
	 *
	 * @var array<int,array{owner:bool,approved:bool}>
	 */
	private $totp_trust = array();

	/**
	 * Before an authenticator is set up or removed, note whether the account is
	 * the valid owner or validly approved.
	 *
	 * @param int $user_id User ID.
	 */
	public function before_totp_change( $user_id ): void {
		$user_id = (int) $user_id;
		$user    = get_userdata( $user_id );
		if ( ! $user instanceof \WP_User || ! \SWPH_Gate_Enforcer::armed() ) {
			return;
		}
		\SWPH_Gate_Enforcer::flush();
		$record                       = \SWPH_Gate_Enforcer::state()['users'][ \SWPH_Gate_Enforcer::record_key( $user_id ) ] ?? null;
		$fp                           = \SWPH_Gate_Enforcer::fingerprint( $user );
		$this->totp_trust[ $user_id ] = array(
			'owner'    => \SWPH_Gate_Enforcer::owner() === $user_id,
			'approved' => is_array( $record ) && '' !== $fp && hash_equals( \SWPH_Gate_Enforcer::approval_sig( $user, $fp ), (string) ( $record['sig'] ?? '' ) ),
		);
	}

	/**
	 * After the change, renew the ID signatures for the new authenticator, but
	 * only if the account was valid before it. An authenticator set up on an
	 * account taken over by a database write doesn't get this.
	 *
	 * @param int $user_id User ID.
	 */
	public function after_totp_change( $user_id ): void {
		$user_id = (int) $user_id;
		$trust   = $this->totp_trust[ $user_id ] ?? null;
		unset( $this->totp_trust[ $user_id ] );
		$user = get_userdata( $user_id );
		if ( ! $trust || ! $user instanceof \WP_User ) {
			return;
		}
		$state = \SWPH_Gate_Enforcer::state();
		$tag   = self::totp_tag( $user_id );
		if ( $trust['owner'] ) {
			$state['owner_id_sig'] = \SWPH_Gate_Enforcer::owner_id_sig( $user, $tag );
		}
		$key = \SWPH_Gate_Enforcer::record_key( $user_id );
		if ( $trust['approved'] && isset( $state['users'][ $key ] ) ) {
			$state['users'][ $key ]['id_sig'] = \SWPH_Gate_Enforcer::approval_id_sig( $user, \SWPH_Gate_Enforcer::fingerprint( $user ), $tag );
		}
		update_site_option( \SWPH_Gate_Enforcer::OPTION, $state );
		\SWPH_Gate_Enforcer::flush();
	}

	/**
	 * Drop a deleted or removed account's approval, so a new account can't reuse it.
	 *
	 * @param int $user_id User ID.
	 */
	public function forget_user( $user_id ): void {
		$state = \SWPH_Gate_Enforcer::state();
		$key   = \SWPH_Gate_Enforcer::record_key( (int) $user_id );
		if ( isset( $state['users'][ $key ] ) ) {
			unset( $state['users'][ $key ] );
			update_site_option( \SWPH_Gate_Enforcer::OPTION, $state );
			\SWPH_Gate_Enforcer::flush();
		}
	}

	/**
	 * Roles whose capabilities differ from what the owner approved.
	 *
	 * @return array<string,array{added:string[],removed:string[]}>
	 */
	public function role_changes(): array {
		$out = array();
		foreach ( array_keys( wp_roles()->roles ) as $role ) {
			$role = (string) $role;
			if ( \SWPH_Gate_Enforcer::basic_role( $role ) ) {
				continue;
			}
			$now      = \SWPH_Gate_Enforcer::role_caps( $role );
			$approved = \SWPH_Gate_Enforcer::approved_role_caps( $role );
			$added    = array_values( array_diff( $now, (array) $approved ) );
			if ( $added || null === $approved ) {
				$out[ $role ] = array(
					'added'   => $added,
					'removed' => array_values( array_diff( (array) $approved, $now ) ),
				);
			}
		}
		return $out;
	}

	/**
	 * Signed snapshot of a role's current capabilities.
	 *
	 * @param string $role Role.
	 */
	private function role_record( string $role ): array {
		$caps = \SWPH_Gate_Enforcer::role_caps( $role );
		return array(
			'caps' => $caps,
			'at'   => time(),
			'sig'  => \SWPH_Gate_Enforcer::role_sig( $role, $caps ),
		);
	}

	/**
	 * Remember an account whose powers may have changed.
	 *
	 * @param int $user_id User ID.
	 */
	public function note_change( $user_id ): void {
		// after_password_reset passes the user, not the number.
		$this->changed[] = $user_id instanceof \WP_User ? (int) $user_id->ID : (int) $user_id;
	}

	/**
	 * Catch capability changes made straight to user meta.
	 *
	 * @param int    $meta_id  Meta ID.
	 * @param int    $user_id  User ID.
	 * @param string $meta_key Meta key.
	 */
	public function note_meta( $meta_id, $user_id, $meta_key ): void {
		unset( $meta_id );
		global $wpdb;
		if ( is_string( $meta_key ) && $wpdb->get_blog_prefix() . 'capabilities' === $meta_key ) {
			$this->changed[] = (int) $user_id;
		}
		\SWPH_Gate_Enforcer::flush();
	}

	/**
	 * Email the owner once per request about accounts now waiting. The email links
	 * to the Approvals page; it can't approve anything by itself.
	 */
	public function send_notice(): void {
		if ( ! $this->changed || ! \SWPH_Gate_Enforcer::armed() ) {
			return;
		}
		$owner = get_userdata( \SWPH_Gate_Enforcer::owner() );
		if ( ! $owner instanceof \WP_User ) {
			return;
		}
		\SWPH_Gate_Enforcer::flush();
		$names = array();
		$roles = array();
		$ids   = array();
		foreach ( array_unique( $this->changed ) as $user_id ) {
			$user = get_userdata( $user_id );
			if ( $user instanceof \WP_User && ! \SWPH_Gate_Enforcer::approved( $user ) ) {
				$names[] = $user->user_login . ' (' . implode( ', ', (array) $user->roles ) . ')';
				$roles   = array_merge( $roles, array_map( 'strval', (array) $user->roles ) );
				$ids[]   = (int) $user->ID;
			}
		}
		$this->changed = array();
		if ( ! $names ) {
			return;
		}

		/**
		 * Fires when accounts were given more powers and are held until the owner approves.
		 *
		 * @param string[] $roles Roles of the held accounts. No names, on purpose: alerts use this.
		 * @param int[]    $ids   Their account numbers, for the activity log on this site.
		 */
		do_action( 'swph_gate_held', array_values( array_unique( $roles ) ), $ids );
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		wp_mail(
			$owner->user_email,
			/* translators: %s: site name. */
			sprintf( __( '[%s] An account is waiting for your approval', 'baltoro-secure-my-site' ), $site ),
			sprintf(
				/* translators: 1: list of accounts, 2: approvals page URL. */
				__( "These accounts were given more than subscriber powers and can't use them until you approve:\n\n%1\$s\n\nReview them here, with your authenticator app:\n%2\$s\n\nIf you didn't expect this, someone may have broken in. Deny the accounts and change your passwords.", 'baltoro-secure-my-site' ),
				implode( "\n", $names ),
				$this->page_url()
			)
		);
	}

	/**
	 * Admin notices: for held accounts, and for the owner when some are waiting.
	 */
	public function notices(): void {
		$user = wp_get_current_user();
		if ( ! $user->exists() ) {
			return;
		}
		if ( ! \SWPH_Gate_Enforcer::armed() ) {
			// Only on our own pages: a setup hint, not something to push everywhere.
			if ( Page::notice_screen() && ! $this->covered_screen() && current_user_can( Page::capability() ) && ! Plugin::in_recovery_mode() ) {
				printf(
					'<div class="notice notice-info"><p>%s <a href="%s">%s</a></p></div>',
					esc_html__( 'New admin accounts and role upgrades are not checked yet.', 'baltoro-secure-my-site' ),
					esc_url( $this->page_url() ),
					esc_html__( 'Turn on approvals', 'baltoro-secure-my-site' )
				);
			}
			return;
		}
		// Problems that block work show on the dashboard, the users list and our pages only.
		if ( ! Page::notice_screen( array( 'dashboard', 'users', 'profile' ) ) ) {
			return;
		}
		if ( 0 === \SWPH_Gate_Enforcer::owner() ) {
			echo '<div class="notice notice-error"><p>' . esc_html__( 'Approvals are on but have no valid site owner, so admin powers are held. If the owner changed their password or email, they just need to log in again with their authenticator app. Otherwise, add define( \'SWPH_RECOVERY_MODE\', true ); to wp-config.php and set up approvals again under Baltoro Security > Approvals.', 'baltoro-secure-my-site' ) . '</p></div>';
			return;
		}
		if ( false === \SWPH_Gate_Enforcer::allowed( $user ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Your account is waiting for the site owner\'s approval. Until then you can only use subscriber features.', 'baltoro-secure-my-site' ) . '</p></div>';
			return;
		}
		if ( \SWPH_Gate_Enforcer::owner() === $user->ID ) {
			$waiting = count( $this->pending() ) + count( $this->role_changes() );
			if ( $waiting ) {
				printf(
					'<div class="notice notice-warning"><p>%s <a href="%s">%s</a></p></div>',
					/* translators: %d: number of accounts. */
					esc_html( sprintf( _n( '%d account is waiting for your approval.', '%d accounts are waiting for your approval.', $waiting, 'baltoro-secure-my-site' ), $waiting ) ),
					esc_url( $this->page_url() ),
					esc_html__( 'Review', 'baltoro-secure-my-site' )
				);
			}
		}
	}

	/**
	 * Screens that already ask for approvals in their own content: the dashboard,
	 * the setup screen and the Approvals page.
	 */
	private function covered_screen(): bool {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen ) {
			return false;
		}
		$id = (string) $screen->id;
		foreach ( array( '_page_' . Page::SLUG, '_page_' . self::SLUG ) as $end ) {
			if ( substr( $id, -strlen( $end ) ) === $end ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Accounts on this site with more than basic powers.
	 *
	 * @return \WP_User[]
	 */
	public function elevated(): array {
		$basic = array();
		foreach ( array_keys( wp_roles()->roles ) as $role ) {
			if ( \SWPH_Gate_Enforcer::basic_role( (string) $role ) ) {
				$basic[] = $role;
			}
		}
		$users = get_users(
			array(
				'role__not_in' => $basic,
				'number'       => 1000,
				'fields'       => 'all',
			)
		);
		if ( is_multisite() ) {
			foreach ( get_super_admins() as $login ) {
				$super = get_user_by( 'login', $login );
				if ( $super instanceof \WP_User ) {
					$users[] = $super;
				}
			}
		}
		$out = array();
		foreach ( $users as $user ) {
			if ( $user instanceof \WP_User && '' !== \SWPH_Gate_Enforcer::fingerprint( $user ) ) {
				$out[ $user->ID ] = $user;
			}
		}
		return $out;
	}

	/**
	 * Elevated accounts not yet approved.
	 *
	 * @return \WP_User[]
	 */
	public function pending(): array {
		return array_filter(
			$this->elevated(),
			static function ( $user ) {
				return ! \SWPH_Gate_Enforcer::approved( $user );
			}
		);
	}

	/**
	 * Render the Approvals page.
	 */
	public function render(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		if ( is_multisite() ) {
			echo '<div class="wrap swph"><h1>' . esc_html__( 'Approvals', 'baltoro-secure-my-site' ) . '</h1><p>' . esc_html__( 'Approvals are not available on multisite networks yet.', 'baltoro-secure-my-site' ) . '</p></div>';
			return;
		}
		$me = wp_get_current_user();
		echo '<div class="wrap swph">' . Help::heading( 'h1', __( 'Approvals', 'baltoro-secure-my-site' ), 'new-admin-approval', '', 'approvals' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$msg = isset( $_GET['swph_msg'] ) ? sanitize_key( wp_unslash( $_GET['swph_msg'] ) ) : '';
		$this->render_message( $msg );

		if ( Plugin::in_recovery_mode() ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Recovery mode is on, so approvals are paused. Remove SWPH_RECOVERY_MODE from wp-config.php when you are done.', 'baltoro-secure-my-site' ) . '</p></div>';
		}

		if ( 0 === \SWPH_Gate_Enforcer::owner() ) {
			$this->render_setup( $me );
			echo '</div>';
			return;
		}

		$owner = \SWPH_Gate_Enforcer::owner();
		if ( $owner !== $me->ID ) {
			$owner_user = get_userdata( $owner );
			/* translators: %s: owner's display name. */
			echo '<p>' . esc_html( sprintf( __( 'Only the site owner, %s, can approve accounts.', 'baltoro-secure-my-site' ), $owner_user ? $owner_user->display_name : __( '(unknown)', 'baltoro-secure-my-site' ) ) ) . '</p></div>';
			return;
		}
		$pending  = $this->pending();
		$approved = array_diff_key( $this->elevated(), $pending );
		unset( $approved[ $me->ID ] );

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-testid="swph-approvals-form">';
		echo '<input type="hidden" name="action" value="swph_gate_decide" />';
		wp_nonce_field( 'swph_gate_decide' );
		echo '<h2>' . esc_html__( 'Waiting for approval', 'baltoro-secure-my-site' ) . '</h2>';
		if ( $pending ) {
			$this->render_table( $pending, array( 'approve', 'deny' ) );
		} else {
			echo '<p>' . esc_html__( 'Nothing is waiting.', 'baltoro-secure-my-site' ) . '</p>';
		}
		$roles = $this->role_changes();
		if ( $roles ) {
			echo '<h2>' . esc_html__( 'Role changes waiting', 'baltoro-secure-my-site' ) . '</h2>';
			echo '<p>' . esc_html__( 'These roles are new or gained capabilities since you last approved them, often because a plugin was installed or updated. Members can\'t use those capabilities until you approve the role here, even if you approve their account.', 'baltoro-secure-my-site' ) . '</p>';
			echo '<table class="widefat striped" data-testid="swph-role-changes"><thead><tr><th scope="col">' . esc_html__( 'Role', 'baltoro-secure-my-site' ) . '</th><th scope="col">' . esc_html__( 'New capabilities', 'baltoro-secure-my-site' ) . '</th><th scope="col">' . esc_html__( 'Decision', 'baltoro-secure-my-site' ) . '</th></tr></thead><tbody>';
			$names = wp_roles()->get_names();
			foreach ( $roles as $role => $change ) {
				$name = self::role_name( $role, $names );
				echo '<tr><th scope="row">' . esc_html( $name ) . '</th><td><code>' . esc_html( implode( ', ', $change['added'] ) ) . '</code></td><td>';
				/* translators: %s: role name. */
				$about = sprintf( __( 'the %s role', 'baltoro-secure-my-site' ), $name );
				echo '<label><input type="checkbox" name="swph_role[' . esc_attr( $role ) . ']" value="' . esc_attr( md5( implode( ',', \SWPH_Gate_Enforcer::role_caps( $role ) ) ) ) . '" /> ' . esc_html__( 'Approve', 'baltoro-secure-my-site' ) . '<span class="screen-reader-text"> ' . esc_html( $about ) . '</span></label></td></tr>';
			}
			echo '</tbody></table>';
		}
		echo '<h2>' . esc_html__( 'Approved', 'baltoro-secure-my-site' ) . '</h2>';
		if ( $approved ) {
			$this->render_table( $approved, array( 'revoke' ) );
		} else {
			echo '<p>' . esc_html__( 'Only you.', 'baltoro-secure-my-site' ) . '</p>';
		}
		$this->render_code_field( __( 'Apply decisions', 'baltoro-secure-my-site' ) );
		echo '</form></div>';
	}

	/**
	 * First-time setup.
	 *
	 * @param \WP_User $me Current user.
	 */
	private function render_setup( \WP_User $me ): void {
		echo '<p>' . esc_html__( 'Once approvals are on, any new account or role change with more than subscriber powers gets nothing until you approve it here with your authenticator app. That stops a break-in from quietly creating a new admin.', 'baltoro-secure-my-site' ) . '</p>';
		if ( ! self::can_claim() ) {
			printf(
				'<p>%s</p>',
				sprintf(
					/* translators: %s: the line to add to wp-config.php. */
					esc_html__( 'There is no valid site owner right now. If you are the owner and your password or email was changed, just log in again with your authenticator app. Otherwise, to choose the owner again, add %s to wp-config.php, come back to this page, then remove the line.', 'baltoro-secure-my-site' ),
					'<code>define( \'SWPH_RECOVERY_MODE\', true );</code>'
				)
			);
			return;
		}
		if ( null === Account::totp_secret( $me->ID ) ) {
			echo '<ol class="swph-steps" data-testid="swph-approvals-steps">';
			printf(
				'<li><p class="swph-steps__text">%s</p><a class="button button-primary" href="%s">%s</a></li>',
				esc_html__( 'Set up an authenticator app on your profile. You will be the site owner who approves accounts, and each approval needs a code from the app.', 'baltoro-secure-my-site' ),
				esc_url( self_admin_url( 'profile.php#swph-2fa' ) ),
				esc_html__( 'Set up the app', 'baltoro-secure-my-site' )
			);
			printf( '<li><p class="swph-steps__text">%s</p></li>', esc_html__( 'Come back to this page and turn on approvals with a code from the app.', 'baltoro-secure-my-site' ) );
			echo '</ol>';
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$msg = isset( $_GET['swph_msg'] ) ? sanitize_key( wp_unslash( $_GET['swph_msg'] ) ) : '';
		if ( 'nokey' === $msg && ! \SWPH_Gate_Enforcer::strong() ) {
			echo '<p><code>' . esc_html( (string) ConfigWriter::define_line( 'SWPH_GATE_KEY', wp_generate_password( 64, false ) ) ) . '<br />' . esc_html( "define( 'SWPH_RECOVERY_MODE', true );" ) . '</code></p>';
		}
		$others = $this->elevated();
		unset( $others[ $me->ID ] );
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-testid="swph-approvals-arm-form">';
		echo '<input type="hidden" name="action" value="swph_gate_arm" />';
		wp_nonce_field( 'swph_gate_arm' );
		if ( $others ) {
			echo '<p>' . esc_html__( 'These accounts already have more than subscriber powers. Untick any you don\'t recognise; they will be held until you approve them.', 'baltoro-secure-my-site' ) . '</p>';
			$this->render_table( $others, array( 'keep' ) );
		}
		$this->render_code_field( __( 'Turn on approvals', 'baltoro-secure-my-site' ) );
		echo '</form>';
	}

	/**
	 * Table of accounts with decision controls.
	 *
	 * @param \WP_User[] $users   Users.
	 * @param string[]   $choices Choices: keep (checkbox), approve, deny, revoke.
	 */
	private function render_table( array $users, array $choices ): void {
		echo '<table class="widefat striped" data-testid="swph-accounts"><thead><tr><th scope="col">' . esc_html__( 'Account', 'baltoro-secure-my-site' ) . '</th><th scope="col">' . esc_html__( 'Email', 'baltoro-secure-my-site' ) . '</th><th scope="col">' . esc_html__( 'Powers', 'baltoro-secure-my-site' ) . '</th><th scope="col">' . esc_html__( 'Created', 'baltoro-secure-my-site' ) . '</th><th scope="col">' . esc_html__( 'Decision', 'baltoro-secure-my-site' ) . '</th></tr></thead><tbody>';
		$labels = array(
			'approve' => __( 'Approve', 'baltoro-secure-my-site' ),
			'deny'    => __( 'Deny (make subscriber)', 'baltoro-secure-my-site' ),
			'revoke'  => __( 'Remove approval', 'baltoro-secure-my-site' ),
		);
		$names  = wp_roles()->get_names();
		foreach ( $users as $user ) {
			$fp     = \SWPH_Gate_Enforcer::fingerprint( $user );
			$powers = \SWPH_Gate_Enforcer::powers( $user );
			$roles  = array();
			foreach ( $powers['roles'] as $role ) {
				$roles[] = self::role_name( $role, $names );
			}
			if ( $powers['super'] ) {
				$roles[] = __( 'Network admin', 'baltoro-secure-my-site' );
			}
			// The login leads: the account itself can set its display name to anything.
			$who = (string) $user->user_login;

			echo '<tr data-testid="swph-account" data-user="' . esc_attr( (string) $user->ID ) . '"><th scope="row">';
			printf( '<a class="swph-account__name" href="%s">%s</a>', esc_url( get_edit_user_link( $user->ID ) ), esc_html( $who ) );
			if ( '' !== (string) $user->display_name && $user->display_name !== $user->user_login ) {
				echo '<span class="swph-account__login">' . esc_html( (string) $user->display_name ) . '</span>';
			}
			echo '</th>';
			echo '<td>' . esc_html( $user->user_email ) . '</td>';
			echo '<td class="swph-powers">' . esc_html( $roles ? implode( ', ', $roles ) : __( 'No role', 'baltoro-secure-my-site' ) );
			if ( $powers['caps'] ) {
				/* translators: %d: number of capabilities. */
				$extra = sprintf( _n( 'plus %d extra capability', 'plus %d extra capabilities', count( $powers['caps'] ), 'baltoro-secure-my-site' ), count( $powers['caps'] ) );
				echo '<details><summary>' . esc_html( $extra ) . '</summary><code>' . esc_html( implode( ', ', $powers['caps'] ) ) . '</code></details>';
			}
			echo '<input type="hidden" name="swph_fp[' . esc_attr( (string) $user->ID ) . ']" value="' . esc_attr( md5( $fp ) ) . '" /></td>';
			$created = strtotime( (string) $user->user_registered . ' UTC' );
			echo '<td>' . esc_html( $created ? wp_date( (string) get_option( 'date_format' ), $created ) : (string) $user->user_registered ) . '</td><td>';
			if ( in_array( 'keep', $choices, true ) ) {
				echo '<label><input type="checkbox" name="swph_keep[]" value="' . esc_attr( (string) $user->ID ) . '" checked /> ' . esc_html__( 'Approve', 'baltoro-secure-my-site' ) . '<span class="screen-reader-text"> ' . esc_html( $who ) . '</span></label>';
			} else {
				/* translators: %s: account name. */
				$about = sprintf( __( 'Decision for %s', 'baltoro-secure-my-site' ), $who );
				echo '<select name="swph_decision[' . esc_attr( (string) $user->ID ) . ']" aria-label="' . esc_attr( $about ) . '"><option value="">' . esc_html__( 'No change', 'baltoro-secure-my-site' ) . '</option>';
				foreach ( $choices as $choice ) {
					echo '<option value="' . esc_attr( $choice ) . '">' . esc_html( $labels[ $choice ] ) . '</option>';
				}
				echo '</select>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * A role's name for the approval tables, with its slug when they differ,
	 * since role editors let an admin rename a powerful role to anything.
	 *
	 * @param string               $role  Role slug.
	 * @param array<string,string> $names Role names from wp_roles().
	 */
	private static function role_name( string $role, array $names ): string {
		if ( ! isset( $names[ $role ] ) ) {
			return $role;
		}
		$name = translate_user_role( $names[ $role ] );
		return strtolower( $name ) === strtolower( $role ) ? $name : $name . ' (' . $role . ')';
	}

	/**
	 * The authenticator code field and the form's button.
	 *
	 * @param string $button Button text.
	 */
	private function render_code_field( string $button ): void {
		echo '<div class="swph-code-field"><p><label for="swph_gate_code"><strong>' . esc_html__( 'Confirm with your authenticator app', 'baltoro-secure-my-site' ) . '</strong></label><br />';
		echo '<span class="description" id="swph_gate_code_help">' . esc_html__( 'Enter the 6-digit code from the app, or a backup code.', 'baltoro-secure-my-site' ) . '</span><br />';
		echo '<input type="text" id="swph_gate_code" name="swph_gate_code" class="regular-text" autocomplete="one-time-code" aria-describedby="swph_gate_code_help" required data-testid="swph-gate-code" /></p>';
		submit_button( $button, 'primary', 'submit', false, array( 'data-testid' => 'swph-gate-submit' ) );
		echo '</div>';
	}

	/**
	 * Result messages.
	 *
	 * @param string $msg Message key.
	 */
	private function render_message( string $msg ): void {
		$messages = array(
			'armed'    => array( 'success', __( 'Approvals are on. You are the site owner.', 'baltoro-secure-my-site' ) ),
			'nokey'    => array( 'error', __( 'Approvals were not turned on, because wp-config.php could not be changed. Add the two lines shown below to wp-config.php by hand, above the line that says "That\'s all, stop editing". Then come back to this page, turn on approvals, and remove the SWPH_RECOVERY_MODE line.', 'baltoro-secure-my-site' ) ),
			'recovery' => array( 'error', __( 'Approvals are already on, so a new site owner can only be chosen in recovery mode.', 'baltoro-secure-my-site' ) ),
			'nomu'     => array( 'error', __( 'Approvals were not turned on, because the wp-content/mu-plugins folder is not writable. Make it writable for WordPress, then try again.', 'baltoro-secure-my-site' ) ),
			'done'     => array( 'success', __( 'Your decisions were applied.', 'baltoro-secure-my-site' ) ),
			'badcode'  => array( 'error', __( 'That code was not right, so nothing changed.', 'baltoro-secure-my-site' ) ),
			'stale'    => array( 'error', __( 'For safety, please log out and in again before approving accounts.', 'baltoro-secure-my-site' ) ),
			'nototp'   => array( 'error', __( 'Set up an authenticator app first.', 'baltoro-secure-my-site' ) ),
		);
		if ( isset( $messages[ $msg ] ) ) {
			printf( '<div class="notice notice-%s inline"><p>%s</p></div>', esc_attr( $messages[ $msg ][0] ), esc_html( $messages[ $msg ][1] ) );
		}
	}

	/**
	 * Whether an owner may be named from this page now. Only on a site that never
	 * had one, or in recovery mode. Once approvals are on, an owner whose signature
	 * stopped matching can't be replaced by another approved admin: that takes
	 * access to wp-config.php.
	 */
	public static function can_claim(): bool {
		if ( Plugin::in_recovery_mode() ) {
			return true;
		}
		return ! \SWPH_Gate_Enforcer::armed() && 0 === \SWPH_Gate_Enforcer::owner_id();
	}

	/**
	 * Turn approvals on.
	 */
	public function handle_arm(): void {
		// Allowed in recovery mode too, which is how a site that lost its approval
		// list (but still has the key in wp-config.php) gets an owner again.
		$this->check_request( 'swph_gate_arm', true );
		$me = wp_get_current_user();
		if ( 0 !== \SWPH_Gate_Enforcer::owner() ) {
			$this->back( 'done' );
		}
		if ( ! self::can_claim() ) {
			$this->back( 'recovery' );
		}
		if ( null === Account::totp_secret( $me->ID ) ) {
			$this->back( 'nototp' );
		}
		$this->check_code( $me );

		// The must-use copy keeps approvals working if this plugin is switched off,
		// so without it approvals are not turned on at all.
		if ( ! $this->install_mu_plugin() ) {
			$this->back( 'nomu' );
		}

		// The signing key must live in wp-config.php, out of reach of anyone who can
		// only change the database. If it can't be written there, nothing is turned on.
		if ( ! \SWPH_Gate_Enforcer::strong() ) {
			$key = wp_generate_password( 64, false );
			if ( true !== ConfigWriter::write_block( ConfigWriter::WP_CONFIG, 'gate-key', (string) ConfigWriter::define_line( 'SWPH_GATE_KEY', $key ) ) ) {
				$this->back( 'nokey' );
			}
			\SWPH_Gate_Enforcer::$runtime_key = $key;
		}
		Account::seal_all();

		$state = array(
			'owner'        => $me->ID,
			'owner_sig'    => \SWPH_Gate_Enforcer::owner_sig( $me ),
			'owner_id_sig' => \SWPH_Gate_Enforcer::owner_id_sig( $me, self::totp_tag( $me->ID ) ),
			'armed'        => 1,
			'armed_sig'    => \SWPH_Gate_Enforcer::sign( 'armed|' . $me->ID ),
			'users'        => array(),
			'roles'        => array(),
		);
		// On first setup every role is approved as it is now. When an owner is named
		// again in recovery mode, only role approvals that still hold are kept; any
		// other role waits under "Role changes waiting" for the new owner.
		$first = 0 === \SWPH_Gate_Enforcer::owner_id();
		$old   = (array) ( \SWPH_Gate_Enforcer::state()['roles'] ?? array() );
		foreach ( array_keys( wp_roles()->roles ) as $role ) {
			$role = (string) $role;
			if ( \SWPH_Gate_Enforcer::basic_role( $role ) ) {
				continue;
			}
			if ( $first ) {
				$state['roles'][ $role ] = $this->role_record( $role );
			} elseif ( null !== \SWPH_Gate_Enforcer::approved_role_caps( $role ) ) {
				$state['roles'][ $role ] = $old[ $role ];
			}
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in check_request().
		$keep     = isset( $_POST['swph_keep'] ) ? array_map( 'absint', (array) wp_unslash( $_POST['swph_keep'] ) ) : array();
		$elevated = $this->elevated();
		foreach ( $keep as $user_id ) {
			if ( isset( $elevated[ $user_id ] ) && $this->shown( $elevated[ $user_id ] ) ) {
				$state['users'][ \SWPH_Gate_Enforcer::record_key( $user_id ) ] = $this->record( $elevated[ $user_id ], $me );
			}
		}
		update_site_option( \SWPH_Gate_Enforcer::OPTION, $state );
		\SWPH_Gate_Enforcer::flush();

		/**
		 * Fires when approvals are turned on.
		 *
		 * @param int $owner Owner user ID.
		 */
		do_action( 'swph_gate_armed', $me->ID );
		$this->back( 'armed' );
	}

	/**
	 * Apply the owner's decisions.
	 */
	public function handle_decide(): void {
		$this->check_request( 'swph_gate_decide' );
		$me = wp_get_current_user();
		if ( ! \SWPH_Gate_Enforcer::armed() || \SWPH_Gate_Enforcer::owner() !== $me->ID ) {
			wp_die( esc_html__( 'Only the site owner can approve accounts.', 'baltoro-secure-my-site' ), 403 );
		}
		$this->check_code( $me );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in check_request().
		$decisions = isset( $_POST['swph_decision'] ) ? map_deep( (array) wp_unslash( $_POST['swph_decision'] ), 'sanitize_key' ) : array();
		$state     = \SWPH_Gate_Enforcer::state();
		$users     = isset( $state['users'] ) && is_array( $state['users'] ) ? $state['users'] : array();
		$elevated  = $this->elevated();
		foreach ( $decisions as $user_id => $decision ) {
			$user_id  = absint( $user_id );
			$decision = sanitize_key( (string) $decision );
			if ( ! isset( $elevated[ $user_id ] ) || $user_id === $me->ID ) {
				continue;
			}
			$user = $elevated[ $user_id ];
			$key  = \SWPH_Gate_Enforcer::record_key( $user_id );
			if ( 'approve' === $decision ) {
				// Only approve the powers the owner was shown.
				if ( ! $this->shown( $user ) ) {
					continue;
				}
				// Approves the account only. A role the owner hasn't approved yet stays
				// under "Role changes waiting" until its own box is ticked.
				$users[ $key ] = $this->record( $user, $me );
			} elseif ( 'revoke' === $decision ) {
				unset( $users[ $key ] );
			} elseif ( 'deny' === $decision ) {
				unset( $users[ $key ] );
				$this->demote( $user );
			} else {
				continue;
			}
			/**
			 * Fires for each approval decision.
			 *
			 * @param int    $user_id  Account decided on.
			 * @param string $decision approve, deny or revoke.
			 * @param int    $owner    Owner.
			 */
			do_action( 'swph_gate_decision', $user_id, $decision, $me->ID );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in check_request().
		$roles = isset( $_POST['swph_role'] ) ? map_deep( (array) wp_unslash( $_POST['swph_role'] ), 'sanitize_text_field' ) : array();
		$known = array_map( 'strval', array_keys( wp_roles()->roles ) );
		foreach ( $roles as $role => $shown ) {
			// Role names can contain capitals, so match the raw key against real roles.
			$role = (string) $role;
			if ( in_array( $role, $known, true ) && hash_equals( md5( implode( ',', \SWPH_Gate_Enforcer::role_caps( $role ) ) ), (string) $shown ) ) {
				$state['roles'][ $role ] = $this->role_record( $role );
				/** This action is documented above. */
				do_action( 'swph_gate_decision', 0, 'role:' . $role, $me->ID );
			}
		}
		$state['users'] = $users;
		update_site_option( \SWPH_Gate_Enforcer::OPTION, $state );
		\SWPH_Gate_Enforcer::flush();
		$this->back( 'done' );
	}

	/**
	 * Whether the account's powers are still the ones shown on the page.
	 *
	 * @param \WP_User $user User.
	 */
	private function shown( \WP_User $user ): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in check_request().
		$shown = isset( $_POST['swph_fp'][ $user->ID ] ) ? sanitize_text_field( wp_unslash( $_POST['swph_fp'][ $user->ID ] ) ) : '';
		return '' !== $shown && hash_equals( md5( \SWPH_Gate_Enforcer::fingerprint( $user ) ), $shown );
	}

	/**
	 * Signed approval record.
	 *
	 * @param \WP_User $user User.
	 * @param \WP_User $by   Owner.
	 */
	private function record( \WP_User $user, \WP_User $by ): array {
		$fingerprint = \SWPH_Gate_Enforcer::fingerprint( $user );
		return array(
			'fp'     => $fingerprint,
			'by'     => $by->ID,
			'at'     => time(),
			'sig'    => \SWPH_Gate_Enforcer::approval_sig( $user, $fingerprint ),
			'id_sig' => \SWPH_Gate_Enforcer::approval_id_sig( $user, $fingerprint, self::totp_tag( $user->ID ) ),
		);
	}

	/**
	 * Take away an account's powers on this site.
	 *
	 * @param \WP_User $user User.
	 */
	private function demote( \WP_User $user ): void {
		foreach ( array_keys( (array) $user->caps ) as $cap ) {
			if ( ! wp_roles()->is_role( (string) $cap ) ) {
				$user->remove_cap( (string) $cap );
			}
		}
		$user->set_role( 'subscriber' );
		if ( is_multisite() && is_super_admin( $user->ID ) ) {
			revoke_super_admin( $user->ID );
		}
	}

	/**
	 * Capability, nonce and recent-login checks shared by both forms.
	 *
	 * @param string $action         Nonce action.
	 * @param bool   $allow_recovery Whether recovery mode may use it.
	 */
	private function check_request( string $action, bool $allow_recovery = false ): void {
		if ( ! current_user_can( Page::capability() ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
		check_admin_referer( $action );
		if ( Plugin::in_recovery_mode() && ! $allow_recovery ) {
			wp_die( esc_html__( 'Approvals are paused in recovery mode.', 'baltoro-secure-my-site' ), 403 );
		}
		if ( ! $this->recent_login( get_current_user_id() ) ) {
			$this->back( 'stale' );
		}
	}

	/**
	 * Require a good authenticator or backup code. Emailed codes are not enough.
	 *
	 * @param \WP_User $me Current user.
	 */
	private function check_code( \WP_User $me ): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in check_request().
		$code = isset( $_POST['swph_gate_code'] ) ? sanitize_text_field( wp_unslash( $_POST['swph_gate_code'] ) ) : '';
		$ok   = '' !== $code && Account::code_attempt( $me->ID ) && ( Account::verify_totp( $me->ID, $code ) || BackupCodes::consume( $me->ID, $code ) );
		if ( ! $ok ) {
			$this->back( 'badcode' );
		}
		Account::clear_attempts( $me->ID );
	}

	/**
	 * Whether this session logged in recently.
	 *
	 * @param int $user_id User ID.
	 */
	public function recent_login( int $user_id ): bool {
		$session = \WP_Session_Tokens::get_instance( $user_id )->get( wp_get_session_token() );
		return is_array( $session ) && (int) ( $session['login'] ?? 0 ) >= time() - self::RECENT;
	}

	/**
	 * Copy the enforcer into mu-plugins, so it keeps working if this plugin is
	 * switched off or deleted by someone who gets in.
	 */
	public function install_mu_plugin(): bool {
		if ( ! defined( 'WPMU_PLUGIN_DIR' ) || ! wp_mkdir_p( WPMU_PLUGIN_DIR ) ) {
			return false;
		}
		$target = trailingslashit( WPMU_PLUGIN_DIR ) . self::MU_FILE;
		$tmp    = $target . '.swph-tmp';
		// phpcs:disable WordPress.WP.AlternativeFunctions -- Atomic copy of our own file.
		if ( ! copy( SWPH_DIR . 'mu-plugin/gate/' . self::MU_FILE, $tmp ) ) {
			return false;
		}
		$ok = rename( $tmp, $target );
		// phpcs:enable
		if ( ! $ok ) {
			wp_delete_file( $tmp );
		}
		return $ok;
	}

	/**
	 * Keep an installed must-use copy up to date after plugin updates.
	 */
	public function refresh_mu_plugin(): void {
		if ( ! defined( 'WPMU_PLUGIN_DIR' ) || ! \SWPH_Gate_Enforcer::armed() ) {
			return;
		}
		$target = trailingslashit( WPMU_PLUGIN_DIR ) . self::MU_FILE;
		$source = SWPH_DIR . 'mu-plugin/gate/' . self::MU_FILE;
		if ( ! file_exists( $target ) || md5_file( $target ) !== md5_file( $source ) ) {
			$this->install_mu_plugin();
		}
	}

	/**
	 * Approvals page URL.
	 */
	private function page_url(): string {
		return Settings::is_network() ? network_admin_url( 'admin.php?page=' . self::SLUG ) : admin_url( 'admin.php?page=' . self::SLUG );
	}

	/**
	 * Back to the page with a message.
	 *
	 * @param string $msg Message key.
	 */
	private function back( string $msg ): void {
		wp_safe_redirect( add_query_arg( 'swph_msg', $msg, $this->page_url() ) );
		exit;
	}
}
