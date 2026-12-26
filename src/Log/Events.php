<?php
/**
 * Names for activity log events.
 *
 * @package SWPH
 */

namespace SWPH\Log;

defined( 'ABSPATH' ) || exit;

/**
 * Turns stored event codes ("group.action") into words people read, and lists
 * the groups the log can be filtered by.
 */
final class Events {

	/**
	 * Events anyone can cause without an account.
	 */
	const NOISE = array( 'login.failed', 'login.flood', 'login.lockout', 'login.device_bad_token' );

	/**
	 * Event groups, for the filter.
	 *
	 * @return array<string,string> Group code => label.
	 */
	public static function groups(): array {
		return array(
			'login'    => __( 'Logins', 'baltoro-secure-my-site' ),
			'2fa'      => __( 'Two-factor', 'baltoro-secure-my-site' ),
			'user'     => __( 'Users and roles', 'baltoro-secure-my-site' ),
			'approval' => __( 'Administrator approvals', 'baltoro-secure-my-site' ),
			'plugin'   => __( 'Plugins', 'baltoro-secure-my-site' ),
			'theme'    => __( 'Themes', 'baltoro-secure-my-site' ),
			'core'     => __( 'WordPress updates', 'baltoro-secure-my-site' ),
			'settings' => __( 'Security settings', 'baltoro-secure-my-site' ),
			'config'   => __( 'Server files', 'baltoro-secure-my-site' ),
			'log'      => __( 'Activity log', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Severity labels.
	 *
	 * @return array<string,string> Severity => label.
	 */
	public static function severities(): array {
		return array(
			'info'     => __( 'Info', 'baltoro-secure-my-site' ),
			'warning'  => __( 'Warning', 'baltoro-secure-my-site' ),
			'critical' => __( 'Critical', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Every known event and its label.
	 *
	 * @return array<string,string>
	 */
	public static function labels(): array {
		return array(
			'login.success'            => __( 'Logged in', 'baltoro-secure-my-site' ),
			'login.failed'             => __( 'Failed login', 'baltoro-secure-my-site' ),
			'login.logout'             => __( 'Logged out', 'baltoro-secure-my-site' ),
			'login.flood'              => __( 'Many failed logins from one address (not all logged)', 'baltoro-secure-my-site' ),
			'login.sudo'               => __( 'Confirmed password for an important change', 'baltoro-secure-my-site' ),
			'login.sudo_failed'        => __( 'Wrong password when confirming an important change', 'baltoro-secure-my-site' ),
			'login.device_trusted'     => __( 'Trusted a device for 30 days', 'baltoro-secure-my-site' ),
			'login.device_used'        => __( 'Skipped the code on a trusted device', 'baltoro-secure-my-site' ),
			'login.device_bad_token'   => __( 'Trusted-device cookie with an unknown token refused', 'baltoro-secure-my-site' ),
			'login.device_revoked'     => __( 'Trusted device forgotten', 'baltoro-secure-my-site' ),
			'login.device_replay'      => __( 'Copied trusted-device cookie used; device forgotten', 'baltoro-secure-my-site' ),
			'login.lockout'            => __( 'Locked out after failed logins', 'baltoro-secure-my-site' ),
			'2fa.passed'               => __( 'Passed two-factor check', 'baltoro-secure-my-site' ),
			'2fa.changed'              => __( 'Authenticator app changed', 'baltoro-secure-my-site' ),
			'2fa.reset'                => __( 'Two-factor reset by an administrator', 'baltoro-secure-my-site' ),
			'user.created'             => __( 'User created', 'baltoro-secure-my-site' ),
			'user.deleted'             => __( 'User deleted', 'baltoro-secure-my-site' ),
			'user.role_changed'        => __( 'Role changed', 'baltoro-secure-my-site' ),
			'user.role_added'          => __( 'Extra role given', 'baltoro-secure-my-site' ),
			'user.role_removed'        => __( 'Role taken away', 'baltoro-secure-my-site' ),
			'user.super_added'         => __( 'Made a network administrator', 'baltoro-secure-my-site' ),
			'user.super_removed'       => __( 'No longer a network administrator', 'baltoro-secure-my-site' ),
			'user.password_changed'    => __( 'Password changed', 'baltoro-secure-my-site' ),
			'user.password_reset'      => __( 'Password reset by email link', 'baltoro-secure-my-site' ),
			'user.email_changed'       => __( 'Email address changed', 'baltoro-secure-my-site' ),
			'approval.armed'           => __( 'Administrator approvals turned on', 'baltoro-secure-my-site' ),
			'approval.decision'        => __( 'Administrator approved or refused', 'baltoro-secure-my-site' ),
			'plugin.installed'         => __( 'Plugin installed', 'baltoro-secure-my-site' ),
			'plugin.updated'           => __( 'Plugin updated', 'baltoro-secure-my-site' ),
			'plugin.activated'         => __( 'Plugin activated', 'baltoro-secure-my-site' ),
			'plugin.deactivated'       => __( 'Plugin deactivated', 'baltoro-secure-my-site' ),
			'plugin.deleted'           => __( 'Plugin deleted', 'baltoro-secure-my-site' ),
			'theme.installed'          => __( 'Theme installed', 'baltoro-secure-my-site' ),
			'theme.updated'            => __( 'Theme updated', 'baltoro-secure-my-site' ),
			'theme.switched'           => __( 'Theme switched', 'baltoro-secure-my-site' ),
			'core.updated'             => __( 'WordPress updated', 'baltoro-secure-my-site' ),
			'settings.changed'         => __( 'Security settings changed', 'baltoro-secure-my-site' ),
			'settings.devices_changed' => __( 'Trusted devices turned on or off', 'baltoro-secure-my-site' ),
			'settings.sudo_changed'    => __( 'Sudo mode turned on or off', 'baltoro-secure-my-site' ),
			'settings.alerts_changed'  => __( 'Alert settings changed', 'baltoro-secure-my-site' ),
			'settings.reset'           => __( 'Security settings reset to defaults', 'baltoro-secure-my-site' ),
			'config.changed'           => __( 'Server file updated by the plugin', 'baltoro-secure-my-site' ),
			'log.exported'             => __( 'Activity log exported', 'baltoro-secure-my-site' ),
			'log.erased'               => __( 'Personal data removed from the activity log', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Label for one event. Unknown codes (from a newer version) show as stored.
	 *
	 * @param string $event Event code.
	 */
	public static function label( string $event ): string {
		$labels = self::labels();
		return $labels[ $event ] ?? $event;
	}

	/**
	 * Which share of the table an event counts towards. Each share has its own
	 * limit (Store::LANES), so events an outsider can cause at will never push
	 * out the ones that matter in an investigation.
	 *
	 * @param array<string,mixed> $row Event fields; see Recorder::record().
	 * @return string noise, account, main or critical.
	 */
	public static function lane( array $row ): string {
		$event = (string) ( $row['event'] ?? '' );
		if ( in_array( $event, self::NOISE, true ) ) {
			return 'noise';
		}
		if ( 'critical' === ( $row['severity'] ?? '' ) ) {
			return 'critical';
		}
		// An administrator's login is what an investigation looks for first.
		if ( 'login.success' === $event && ! empty( $row['privileged'] ) ) {
			return 'main';
		}
		// Open registration: an account that nobody signed in made. It stays out
		// of the noise, because it can be the first sign of a break-in.
		$signup = 'user.created' === $event && 0 === (int) ( $row['user_id'] ?? 0 );
		// Anyone with an account, however small, can repeat these.
		$own = 'user' === ( $row['object_type'] ?? '' ) && (int) ( $row['user_id'] ?? 0 ) > 0 && (int) ( $row['object_id'] ?? 0 ) === (int) $row['user_id'];
		if ( $signup || 0 === strpos( $event, 'login.' ) || '2fa.passed' === $event || ( $own && ( 0 === strpos( $event, 'user.' ) || '2fa.changed' === $event ) ) ) {
			return 'account';
		}
		return 'main';
	}

	/**
	 * A one-line summary of what the event was about, from its stored fields.
	 *
	 * @param array<string,mixed> $row Stored row (context decoded).
	 */
	public static function detail( array $row ): string {
		$context = (array) ( $row['context'] ?? array() );
		$parts   = array();
		if ( isset( $context['known_user'] ) && ! $context['known_user'] ) {
			$parts[] = __( 'No account with that name', 'baltoro-secure-my-site' );
		}
		if ( '' !== (string) ( $context['target'] ?? '' ) ) {
			/* translators: %s: user name. */
			$parts[] = sprintf( __( 'User: %s', 'baltoro-secure-my-site' ), (string) $context['target'] );
		}
		if ( '' !== (string) ( $context['name'] ?? '' ) ) {
			$parts[] = (string) $context['name'];
		} elseif ( in_array( (string) ( $row['object_type'] ?? '' ), array( 'plugin', 'theme', 'core', 'file' ), true ) && '' !== (string) ( $row['object_id'] ?? '' ) ) {
			$parts[] = (string) $row['object_id'];
		}
		if ( '' !== (string) ( $context['role'] ?? '' ) ) {
			/* translators: %s: role. */
			$parts[] = sprintf( __( 'New role: %s', 'baltoro-secure-my-site' ), (string) $context['role'] );
		}
		if ( '' !== (string) ( $context['removed_role'] ?? '' ) ) {
			/* translators: %s: role. */
			$parts[] = sprintf( __( 'Role: %s', 'baltoro-secure-my-site' ), (string) $context['removed_role'] );
		}
		if ( (int) ( $context['entries'] ?? 0 ) > 0 ) {
			/* translators: %d: number of log entries. */
			$parts[] = sprintf( _n( '%d entry', '%d entries', (int) $context['entries'], 'baltoro-secure-my-site' ), (int) $context['entries'] );
		}
		if ( '' !== (string) ( $context['decision'] ?? '' ) ) {
			$parts[] = (string) $context['decision'];
		}
		if ( '' !== (string) ( $context['keys'] ?? '' ) ) {
			$parts[] = (string) $context['keys'];
		}
		if ( '' !== (string) ( $context['reason'] ?? '' ) ) {
			$parts[] = (string) $context['reason'];
		}
		if ( '' !== (string) ( $context['browser'] ?? '' ) ) {
			$parts[] = (string) $context['browser'];
		}
		if ( '' !== (string) ( $context['method'] ?? '' ) ) {
			$parts[] = (string) $context['method'];
		}
		if ( ! empty( $context['via'] ) ) {
			/* translators: %s: cron or cli. */
			$parts[] = sprintf( __( 'via %s', 'baltoro-secure-my-site' ), 'cli' === $context['via'] ? 'WP-CLI' : 'WP-Cron' );
		}
		return implode( ' · ', $parts );
	}
}
