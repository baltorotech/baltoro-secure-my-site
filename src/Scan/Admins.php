<?php
/**
 * Finds administrator accounts that are hidden from the Users screen.
 *
 * @package SWPH
 */

namespace SWPH\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Malware often creates an admin and then hides it with a pre_user_query filter,
 * so it never appears under Users. This scan reads the capabilities straight
 * from the database with plain SQL, which those filters can't touch, and
 * compares the result with what WordPress's own user query returns.
 */
final class Admins {

	/**
	 * Capabilities that make an account powerful enough to take over the site.
	 */
	const POWER_CAPS = array( 'manage_options', 'activate_plugins', 'install_plugins', 'edit_plugins', 'edit_themes', 'edit_users', 'promote_users', 'create_users', 'delete_users', 'update_core', 'unfiltered_upload' );

	/**
	 * Roles on this site that hold any power capability.
	 *
	 * @param array $roles Role name to role data, as in wp_roles()->roles.
	 * @return string[]
	 */
	public static function power_roles( array $roles ): array {
		$out = array();
		foreach ( $roles as $name => $role ) {
			$caps = isset( $role['capabilities'] ) ? array_keys( array_filter( (array) $role['capabilities'] ) ) : array();
			if ( array_intersect( $caps, self::POWER_CAPS ) ) {
				$out[] = (string) $name;
			}
		}
		return $out;
	}

	/**
	 * Whether one stored capabilities value is powerful.
	 *
	 * @param string   $raw         Serialised capabilities meta value.
	 * @param string[] $power_roles Powerful role names.
	 */
	public static function is_powerful( string $raw, array $power_roles ): bool {
		// Never build objects from database content.
		$caps = @unserialize( $raw, array( 'allowed_classes' => false ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize, WordPress.PHP.NoSilencedErrors.Discouraged -- Raw read on purpose; no classes allowed.
		if ( ! is_array( $caps ) ) {
			return false;
		}
		foreach ( $caps as $cap => $granted ) {
			if ( ! $granted ) {
				continue;
			}
			if ( in_array( (string) $cap, $power_roles, true ) || in_array( (string) $cap, self::POWER_CAPS, true ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * IDs of powerful accounts according to the database itself.
	 *
	 * @return int[]
	 */
	public static function raw_ids(): array {
		global $wpdb;
		$power = self::power_roles( wp_roles()->roles );
		$key   = $wpdb->get_blog_prefix() . 'capabilities';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Must bypass user query filters, and must not be cached.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT um.user_id, um.meta_value FROM {$wpdb->usermeta} um INNER JOIN {$wpdb->users} u ON u.ID = um.user_id WHERE um.meta_key = %s", $key ), ARRAY_A );
		$ids  = array();
		foreach ( (array) $rows as $row ) {
			if ( self::is_powerful( (string) $row['meta_value'], $power ) ) {
				$ids[] = (int) $row['user_id'];
			}
		}
		return array_values( array_unique( $ids ) );
	}

	/**
	 * IDs WordPress's normal user query shows for the same accounts.
	 *
	 * @param int[] $ids Account IDs.
	 * @return int[]
	 */
	public static function visible_ids( array $ids ): array {
		if ( array() === $ids ) {
			return array();
		}
		$found = get_users(
			array(
				'include' => $ids,
				'fields'  => 'ID',
				'number'  => count( $ids ),
				'blog_id' => get_current_blog_id(),
			)
		);
		return array_map( 'intval', (array) $found );
	}

	/**
	 * Powerful accounts hidden from the Users screen.
	 *
	 * @return array<int,array{id:int,login:string,registered:string}>
	 */
	public static function hidden(): array {
		global $wpdb;
		$raw    = self::raw_ids();
		$hidden = array_values( array_diff( $raw, self::visible_ids( $raw ) ) );
		$out    = array();
		foreach ( $hidden as $id ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Same reason as above.
			$row   = $wpdb->get_row( $wpdb->prepare( "SELECT user_login, user_registered FROM {$wpdb->users} WHERE ID = %d", $id ), ARRAY_A );
			$out[] = array(
				'id'         => $id,
				'login'      => is_array( $row ) ? (string) $row['user_login'] : '',
				'registered' => is_array( $row ) ? (string) $row['user_registered'] : '',
			);
		}
		return $out;
	}
}
