<?php
/**
 * Plugin Name: Baltoro Secure My Site approvals
 * Description: Keeps new admins and role upgrades powerless until the site owner approves them with a two-factor code. Installed by the Baltoro Secure My Site plugin; remove it only if you have removed that plugin.
 * Version: 1
 * License: GPLv2 or later
 *
 * This file is also loaded by the main plugin, so it must stay self-contained:
 * it runs as a must-use plugin even if the main plugin is deleted.
 *
 * @package SWPH
 */

defined( 'ABSPATH' ) || exit;

if ( ! class_exists( 'SWPH_Gate_Enforcer', false ) ) {

	/**
	 * Strips every capability beyond a subscriber's from accounts that are not on
	 * the owner's signed approved list.
	 *
	 * An account's "fingerprint" is the set of non-basic roles and extra
	 * capabilities it has on this site. Each approval signs the fingerprint and the
	 * account's identity (login, creation time, password hash and email) with a key
	 * kept in wp-config.php. So a role added later, or a password or email changed
	 * straight in the database, breaks the signature and the account gets nothing
	 * until it is approved again. Roles' capability lists are signed too, so adding
	 * capabilities to a role doesn't hand them to its members.
	 */
	final class SWPH_Gate_Enforcer {

		const VERSION   = '2';
		const OPTION    = 'swph_gate';
		const BASE_CAPS = array( 'read', 'level_0', 'exist' );
		const PLUGIN    = 'baltoro-secure-my-site.php';

		/**
		 * Key used in this request before wp-config.php is reloaded with it.
		 *
		 * @var string
		 */
		public static $runtime_key = '';

		/**
		 * Per-request caches.
		 *
		 * @var array
		 */
		private static $cache = array();

		/**
		 * Add the capability filter once.
		 */
		public static function boot(): void {
			if ( has_filter( 'map_meta_cap', array( __CLASS__, 'map' ) ) ) {
				return;
			}
			add_filter( 'map_meta_cap', array( __CLASS__, 'map' ), PHP_INT_MAX, 4 );
			foreach ( array( 'set_user_role', 'add_user_role', 'remove_user_role', 'grant_super_admin', 'revoke_super_admin', 'switch_blog', 'profile_update', 'add_site_option_' . self::OPTION, 'update_site_option_' . self::OPTION, 'delete_site_option_' . self::OPTION, 'update_option_' . self::OPTION, 'update_option_wp_user_roles' ) as $hook ) {
				add_action( $hook, array( __CLASS__, 'flush' ) );
			}
		}

		/**
		 * Forget cached results.
		 */
		public static function flush(): void {
			self::$cache = array();
		}

		/**
		 * Signing key: the wp-config.php constant. It is never kept in the database.
		 * The runtime copy only covers the request that has just written it.
		 */
		public static function key(): string {
			if ( self::strong() ) {
				return SWPH_GATE_KEY;
			}
			return self::$runtime_key;
		}

		/**
		 * Whether the key lives in wp-config.php, out of reach of database-only attacks.
		 */
		public static function strong(): bool {
			return defined( 'SWPH_GATE_KEY' ) && is_string( SWPH_GATE_KEY ) && strlen( SWPH_GATE_KEY ) >= 32;
		}

		/**
		 * Stored state.
		 */
		public static function state(): array {
			if ( ! isset( self::$cache['state'] ) ) {
				$state                = get_site_option( self::OPTION, array() );
				self::$cache['state'] = is_array( $state ) ? $state : array();
			}
			return self::$cache['state'];
		}

		/**
		 * Keyed signature.
		 *
		 * @param string $message Message.
		 */
		public static function sign( string $message ): string {
			return hash_hmac( 'sha256', 'swph-gate|' . $message, self::key() );
		}

		/**
		 * Whether approvals are being enforced. With the key in wp-config.php the gate
		 * is always on, so deleting the database state can't switch it off. Multisite
		 * is not supported yet.
		 */
		public static function armed(): bool {
			if ( isset( self::$cache['armed'] ) ) {
				return self::$cache['armed'];
			}
			$armed = false;
			if ( ( defined( 'SWPH_RECOVERY_MODE' ) && true === SWPH_RECOVERY_MODE ) || is_multisite() ) {
				$armed = false;
			} elseif ( self::strong() ) {
				$armed = true;
			} else {
				$state = self::state();
				$armed = '' !== self::key() && ! empty( $state['armed'] ) && hash_equals( self::sign( 'armed|' . (int) ( $state['owner'] ?? 0 ) ), (string) ( $state['armed_sig'] ?? '' ) );
			}
			self::$cache['armed'] = $armed;
			return $armed;
		}

		/**
		 * What an approval is tied to besides powers: the account's identity and the
		 * things a database write would change to take it over.
		 *
		 * @param WP_User $user User.
		 */
		public static function identity( WP_User $user ): string {
			return $user->ID . '|' . $user->user_login . '|' . $user->user_registered . '|' . hash( 'sha256', (string) $user->user_pass ) . '|' . strtolower( (string) $user->user_email );
		}

		/**
		 * Signature binding the owner role to an account.
		 *
		 * @param WP_User $user User.
		 */
		public static function owner_sig( WP_User $user ): string {
			return self::sign( 'owner|' . self::identity( $user ) );
		}

		/**
		 * Signature on the owner's ID and authenticator, without the password or
		 * email. It proves who the owner is when the full signature needs renewing
		 * after a password reset, so it also covers the authenticator: one set up by
		 * someone who took the account over doesn't match.
		 *
		 * @param WP_User $user User.
		 * @param string  $tag  Tag of the account's authenticator secret.
		 */
		public static function owner_id_sig( WP_User $user, string $tag ): string {
			return self::sign( 'owner-id|' . $user->ID . '|' . $user->user_login . '|' . $user->user_registered . '|' . $tag );
		}

		/**
		 * Signature on an approval's account and powers, without the password or email.
		 *
		 * @param WP_User $user        User.
		 * @param string  $fingerprint Fingerprint approved.
		 * @param string  $tag         Tag of the account's authenticator secret.
		 */
		public static function approval_id_sig( WP_User $user, string $fingerprint, string $tag ): string {
			return self::sign( 'user-id|' . get_current_blog_id() . '|' . $user->ID . '|' . $user->user_login . '|' . $user->user_registered . '|' . $fingerprint . '|' . $tag );
		}

		/**
		 * The owner's user ID as stored, whether or not its signature still holds.
		 */
		public static function owner_id(): int {
			return (int) ( self::state()['owner'] ?? 0 );
		}

		/**
		 * The owner who approves accounts, or 0.
		 */
		public static function owner(): int {
			if ( isset( self::$cache['owner'] ) ) {
				return self::$cache['owner'];
			}
			$id                   = self::owner_id();
			$user                 = $id && '' !== self::key() ? get_userdata( $id ) : false;
			$owner                = $user instanceof WP_User && hash_equals( self::owner_sig( $user ), (string) ( self::state()['owner_sig'] ?? '' ) ) ? $id : 0;
			self::$cache['owner'] = $owner;
			return $owner;
		}

		/**
		 * Whether a role grants nothing beyond the basic capabilities.
		 *
		 * @param string $role Role name.
		 */
		public static function basic_role( string $role ): bool {
			return ! array_diff( self::role_caps( $role ), self::BASE_CAPS );
		}

		/**
		 * Capabilities a role grants now, sorted.
		 *
		 * @param string $role Role name.
		 * @return string[]
		 */
		public static function role_caps( string $role ): array {
			$object = function_exists( 'wp_roles' ) ? wp_roles()->get_role( $role ) : null;
			$caps   = array();
			foreach ( $object ? (array) $object->capabilities : array() as $cap => $granted ) {
				if ( $granted ) {
					$caps[] = (string) $cap;
				}
			}
			sort( $caps );
			return $caps;
		}

		/**
		 * Signature for a role's approved capability list.
		 *
		 * @param string   $role Role name.
		 * @param string[] $caps Capabilities.
		 */
		public static function role_sig( string $role, array $caps ): string {
			sort( $caps );
			return self::sign( 'role|' . get_current_blog_id() . '|' . $role . '|' . implode( ',', $caps ) );
		}

		/**
		 * Capabilities the owner approved for a role, or null if never approved.
		 *
		 * @param string $role Role name.
		 * @return string[]|null
		 */
		public static function approved_role_caps( string $role ): ?array {
			$record = self::state()['roles'][ $role ] ?? null;
			if ( ! is_array( $record ) || ! isset( $record['caps'] ) || ! is_array( $record['caps'] ) ) {
				return null;
			}
			return hash_equals( self::role_sig( $role, $record['caps'] ), (string) ( $record['sig'] ?? '' ) ) ? $record['caps'] : null;
		}

		/**
		 * The account's non-basic roles and extra capabilities on this site.
		 *
		 * @param WP_User $user User.
		 * @return array{roles:string[],caps:string[],super:bool}
		 */
		public static function powers( WP_User $user ): array {
			$roles = array();
			$caps  = array();
			foreach ( (array) $user->caps as $name => $granted ) {
				$name = (string) $name;
				if ( function_exists( 'wp_roles' ) && wp_roles()->is_role( $name ) ) {
					if ( $granted && ! self::basic_role( $name ) ) {
						$roles[] = $name;
					}
				} elseif ( $granted && ! in_array( $name, self::BASE_CAPS, true ) ) {
					$caps[] = $name;
				}
			}
			sort( $roles );
			sort( $caps );
			return array(
				'roles' => $roles,
				'caps'  => $caps,
				'super' => is_multisite() && is_super_admin( $user->ID ),
			);
		}

		/**
		 * The account's powers as a stable string. Empty means basic.
		 *
		 * @param WP_User $user User.
		 */
		public static function fingerprint( WP_User $user ): string {
			$p = self::powers( $user );
			if ( ! $p['roles'] && ! $p['caps'] && ! $p['super'] ) {
				return '';
			}
			return 'r:' . implode( ',', $p['roles'] ) . ';c:' . implode( ',', $p['caps'] ) . ';s:' . ( $p['super'] ? '1' : '0' );
		}

		/**
		 * Signature for an account approval.
		 *
		 * @param WP_User $user        User.
		 * @param string  $fingerprint Fingerprint approved.
		 */
		public static function approval_sig( WP_User $user, string $fingerprint ): string {
			return self::sign( 'user|' . get_current_blog_id() . '|' . self::identity( $user ) . '|' . $fingerprint );
		}

		/**
		 * Key in the approvals list.
		 *
		 * @param int $user_id User ID.
		 */
		public static function record_key( int $user_id ): string {
			return get_current_blog_id() . ':' . $user_id;
		}

		/**
		 * Whether the account itself (not its roles' current capabilities) is approved.
		 *
		 * @param WP_User $user User.
		 */
		public static function approved( WP_User $user ): bool {
			$fingerprint = self::fingerprint( $user );
			if ( '' === $fingerprint ) {
				return true;
			}
			if ( self::owner() === (int) $user->ID ) {
				return true;
			}
			$record = self::state()['users'][ self::record_key( $user->ID ) ] ?? null;
			return is_array( $record ) && hash_equals( self::approval_sig( $user, $fingerprint ), (string) ( $record['sig'] ?? '' ) );
		}

		/**
		 * Capabilities an approved account may use: its extra capabilities plus what
		 * the owner approved for each of its roles. A role that gained capabilities
		 * since then doesn't pass them on until the owner approves the change.
		 * Null means no limit (the owner, or an approved super admin).
		 *
		 * @param WP_User $user User.
		 * @return string[]|null|false False if the account is not approved at all.
		 */
		public static function allowed( WP_User $user ) {
			$key = 'allowed|' . get_current_blog_id() . '|' . $user->ID;
			if ( array_key_exists( $key, self::$cache ) ) {
				return self::$cache[ $key ];
			}
			if ( self::owner() === (int) $user->ID ) {
				$result = null;
			} elseif ( ! self::approved( $user ) ) {
				$result = false;
			} else {
				$p      = self::powers( $user );
				$result = $p['super'] ? null : array_merge( self::BASE_CAPS, $p['caps'] );
				if ( is_array( $result ) ) {
					foreach ( $p['roles'] as $role ) {
						$approved_caps = self::approved_role_caps( $role );
						if ( null !== $approved_caps ) {
							// Some plugins check the role name itself as a capability.
							$result   = array_merge( $result, $approved_caps );
							$result[] = $role;
						}
					}
				}
			}
			self::$cache[ $key ] = $result;
			return $result;
		}

		/**
		 * Deny unapproved powers.
		 *
		 * @param string[] $caps    Primitive capabilities required.
		 * @param string   $cap     Capability asked about.
		 * @param int      $user_id User ID.
		 * @param array    $args    Extra arguments.
		 * @return string[]
		 */
		public static function map( $caps, $cap, $user_id, $args = array() ) {
			if ( ! $user_id || ! is_array( $caps ) || ! self::armed() ) {
				return $caps;
			}
			// The stored owner ID, even while its signature is being renewed, so the
			// owner account is never left open to other admins.
			$owner = self::owner_id();
			if ( (int) $user_id !== $owner && self::protects_owner( (string) $cap, (array) $args, $owner ) ) {
				return array( 'do_not_allow' );
			}
			if ( ! array_diff( $caps, self::BASE_CAPS ) ) {
				return $caps;
			}
			$user = get_userdata( (int) $user_id );
			if ( ! $user instanceof WP_User ) {
				return $caps;
			}
			$allowed = self::allowed( $user );
			if ( null === $allowed ) {
				return $caps;
			}
			if ( false === $allowed || array_diff( $caps, $allowed ) ) {
				return array( 'do_not_allow' );
			}
			return $caps;
		}

		/**
		 * Things only the owner may do: switch off or delete this plugin, and change,
		 * demote or delete the owner's account. Without this, a stolen admin session
		 * could reset the owner's two-factor login and take the owner role.
		 *
		 * @param string $cap   Capability asked about.
		 * @param array  $args  Extra arguments.
		 * @param int    $owner Owner ID.
		 */
		private static function protects_owner( string $cap, array $args, int $owner ): bool {
			if ( in_array( $cap, array( 'deactivate_plugin', 'delete_plugins', 'edit_plugins' ), true ) ) {
				$plugin = isset( $args[0] ) ? (string) $args[0] : '';
				return 'deactivate_plugin' !== $cap || self::PLUGIN === basename( $plugin );
			}
			if ( $owner && in_array( $cap, array( 'edit_user', 'delete_user', 'promote_user', 'remove_user' ), true ) ) {
				return isset( $args[0] ) && (int) $args[0] === $owner;
			}
			// With no valid owner, nobody but recovery mode may change accounts' powers.
			return false;
		}
	}
}

if ( ! defined( 'SWPH_GATE_MU' ) && defined( 'WPMU_PLUGIN_DIR' ) && 0 === strpos( wp_normalize_path( __FILE__ ), wp_normalize_path( WPMU_PLUGIN_DIR ) ) ) {
	define( 'SWPH_GATE_MU', true );
}
SWPH_Gate_Enforcer::boot();
