<?php
/**
 * Two-factor status column on the Users screen.
 *
 * @package SWPH
 */

namespace SWPH\TwoFactor;

use SWPH\Admin\Page;
use SWPH\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Shows administrators who uses this plugin's two-factor login. The header names
 * the plugin, because other security plugins add a 2FA column of their own that
 * only knows about theirs.
 */
final class UsersColumn {

	const COLUMN = 'swph_2fa';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'manage_users_columns', array( $this, 'add' ) );
		add_filter( 'wpmu_users_columns', array( $this, 'add' ) );
		add_filter( 'manage_users_custom_column', array( $this, 'cell' ), 10, 3 );
	}

	/**
	 * Add the column. Only people who manage this plugin see it: a list of
	 * accounts without a second step is useful to an attacker.
	 *
	 * @param array $columns Columns.
	 */
	public function add( $columns ): array {
		$columns = (array) $columns;
		if ( current_user_can( Page::capability() ) ) {
			$columns[ self::COLUMN ] = __( 'Baltoro 2FA', 'baltoro-secure-my-site' );
		}
		return $columns;
	}

	/**
	 * One user's cell.
	 *
	 * @param string $output  Output so far.
	 * @param string $column  Column name.
	 * @param int    $user_id User ID.
	 * @return string
	 */
	public function cell( $output, $column, $user_id ) {
		if ( self::COLUMN !== $column ) {
			return $output;
		}
		// On a multisite, a site admin may list network admins but not edit them.
		if ( ! current_user_can( Page::capability() ) || ! current_user_can( 'edit_user', (int) $user_id ) ) {
			return '';
		}
		$user = get_userdata( (int) $user_id );
		return $user instanceof \WP_User ? esc_html( self::status( $user ) ) : '';
	}

	/**
	 * What protects this user's login, in words.
	 *
	 * @param \WP_User $user User.
	 */
	public static function status( \WP_User $user ): string {
		if ( Plugin::in_recovery_mode() ) {
			return __( 'Paused (recovery mode)', 'baltoro-secure-my-site' );
		}
		$methods = Account::methods( $user );
		$app     = in_array( 'totp', $methods, true );
		$email   = in_array( 'email', $methods, true );
		if ( $app && $email ) {
			return __( 'Authenticator app, email codes', 'baltoro-secure-my-site' );
		}
		if ( $app ) {
			return __( 'Authenticator app', 'baltoro-secure-my-site' );
		}
		if ( $email ) {
			return __( 'Email codes', 'baltoro-secure-my-site' );
		}
		return __( 'Not set up', 'baltoro-secure-my-site' );
	}
}
