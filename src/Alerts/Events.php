<?php
/**
 * One security event stream for email and push alerts.
 *
 * @package SWPH
 */

namespace SWPH\Alerts;

use SWPH\Firewall\Log;
use SWPH\Firewall\SelfCheck;
use SWPH\Malware\Scan;
use SWPH\Module;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Turns the plugin's own hooks into swph_security_event( $type, $fields ).
 *
 * Fields never hold usernames, emails or IP addresses: alerts may pass
 * through outside services. Listeners decide what to send and how often.
 */
final class Events implements Module {

	/**
	 * The action listeners hook into.
	 */
	const ACTION = 'swph_security_event';

	/**
	 * Attack spike: this many blocks within SPIKE_MINUTES, reported at most once an hour.
	 */
	const SPIKE_BLOCKS  = 50;
	const SPIKE_MINUTES = 10;
	const SPIKE_SENT    = 'swph_attack_spike_sent';

	/**
	 * Lockouts are counted and reported once an hour.
	 */
	const LOCKOUTS      = 'swph_alert_lockouts';
	const LOCKOUTS_HOOK = 'swph_alert_lockouts_rollup';

	/**
	 * Settings that are protections, and how each value ranks: a lower rank
	 * after a save means the protection was weakened or switched off.
	 */
	const PROTECTIONS = array(
		'module_login'        => 'bool',
		'module_twofa'        => 'bool',
		'module_gate'         => 'bool',
		'module_hardening'    => 'bool',
		'login_bait'          => 'bool',
		'login_generic_error' => 'bool',
		'captcha_on'          => 'bool',
		'disable_file_editor' => 'bool',
		'force_ssl_admin'     => 'bool',
		'hide_rest_users'     => 'bool',
		'rest_login_only'     => 'bool',
		'block_author_scans'  => 'bool',
		'disable_pingbacks'   => 'bool',
		'lock_registration'   => 'bool',
		'leaked_passwords'    => 'bool',
		'header_nosniff'      => 'bool',
		'header_referrer'     => 'bool',
		'header_frames'       => 'bool',
		'header_hsts'         => 'bool',
		'core_scan_daily'     => 'bool',
		'rules_updates'       => 'bool',
		'vuln_alerts'         => 'bool',
		'firewall_mode'       => array(
			'off' => 0,
			'log' => 1,
			'on'  => 2,
		),
		'xmlrpc_mode'         => array(
			'on'      => 0,
			'limited' => 1,
			'off'     => 2,
		),
		'malware_schedule'    => 'schedule',
	);

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( 'swph_malware_scan_done', array( __CLASS__, 'malware_done' ), 10, 2 );
		add_action( 'swph_gate_held', array( __CLASS__, 'gate_held' ), 10, 1 );
		add_action( 'swph_firewall_blocked', array( __CLASS__, 'firewall_blocked' ), 10, 0 );
		add_action( 'swph_lockout', array( __CLASS__, 'lockout' ), 10, 0 );
		add_action( self::LOCKOUTS_HOOK, array( __CLASS__, 'lockouts_rollup' ) );
		add_action( 'add_option_' . Settings::OPTION, array( __CLASS__, 'option_added' ), 10, 2 );
		add_action( 'update_option_' . Settings::OPTION, array( __CLASS__, 'option_updated' ), 10, 2 );
		add_action( 'add_site_option_' . Settings::OPTION, array( __CLASS__, 'site_option_added' ), 10, 2 );
		add_action( 'update_site_option_' . Settings::OPTION, array( __CLASS__, 'site_option_updated' ), 10, 3 );
		add_action( 'deactivate_' . plugin_basename( SWPH_FILE ), array( __CLASS__, 'deactivated' ) );
	}

	/**
	 * Fire one security event.
	 *
	 * @param string              $type   Event type from the shared contract.
	 * @param array<string,mixed> $fields Event fields.
	 */
	public static function emit( string $type, array $fields = array() ): void {
		/**
		 * Fires for security events that alerts may report.
		 *
		 * @param string              $type   malware_found, admin_created, attack_spike,
		 *                                    login_lockouts, protection_off, plugin_deactivated or vulnerable_found.
		 * @param array<string,mixed> $fields Counts, a role or a settings key; never names or addresses.
		 */
		do_action( 'swph_security_event', $type, $fields );
	}

	/**
	 * A malware scan finished.
	 *
	 * @param array<int,array<string,mixed>> $open Findings in files not marked as safe.
	 * @param array<string,mixed>            $scan The scan.
	 */
	public static function malware_done( $open, $scan = array() ): void {
		$count = is_array( $open ) ? count( Scan::alarming( $open ) ) : 0;
		if ( is_array( $scan ) && ! empty( $scan['rows'] ) ) {
			$count += count( Scan::alarming_rows( $scan ) );
		}
		if ( $count > 0 ) {
			self::emit( 'malware_found', array( 'count' => $count ) );
		}
	}

	/**
	 * Accounts were given more powers and are held by the approval gate.
	 *
	 * @param string[] $roles Roles of the held accounts.
	 */
	public static function gate_held( $roles ): void {
		$roles = array_unique( array_filter( array_map( 'sanitize_key', (array) $roles ) ) );
		if ( array() === $roles ) {
			$roles = array( '' );
		}
		foreach ( $roles as $role ) {
			self::emit( 'admin_created', array( 'role' => $role ) );
		}
	}

	/**
	 * The firewall blocked a request: report a spike once an hour.
	 */
	public static function firewall_blocked(): void {
		if ( get_site_transient( self::SPIKE_SENT ) ) {
			return;
		}
		$blocked = Log::blocked_within( self::SPIKE_MINUTES * MINUTE_IN_SECONDS, time() );
		if ( $blocked < self::SPIKE_BLOCKS ) {
			return;
		}
		set_site_transient( self::SPIKE_SENT, 1, HOUR_IN_SECONDS );
		self::emit(
			'attack_spike',
			array(
				'blocked' => $blocked,
				'minutes' => self::SPIKE_MINUTES,
			)
		);
	}

	/**
	 * Count a lockout. The first one in an hour schedules the report.
	 */
	public static function lockout(): void {
		$now   = time();
		$state = self::lockouts();
		if ( $state['count'] > 0 && $state['since'] <= $now - HOUR_IN_SECONDS ) {
			// The scheduled report didn't run; report the old hour now.
			self::lockouts_rollup();
			$state = self::lockouts();
		}
		if ( 0 === $state['count'] ) {
			$state['since'] = $now;
			if ( ! wp_next_scheduled( self::LOCKOUTS_HOOK ) ) {
				wp_schedule_single_event( $now + HOUR_IN_SECONDS, self::LOCKOUTS_HOOK );
			}
		}
		++$state['count'];
		self::save_lockouts( $state );
	}

	/**
	 * Report the lockouts counted in the last hour.
	 */
	public static function lockouts_rollup(): void {
		$state = self::lockouts();
		self::save_lockouts( null );
		if ( $state['count'] > 0 ) {
			self::emit( 'login_lockouts', array( 'count' => $state['count'] ) );
		}
	}

	/**
	 * Settings stored for the first time on a single site.
	 *
	 * @param string $option Option name.
	 * @param mixed  $value  New value.
	 */
	public static function option_added( $option, $value ): void {
		if ( ! Settings::is_network() ) {
			self::compare( array(), $value );
		}
	}

	/**
	 * Settings saved on a single site.
	 *
	 * @param mixed $old_value Old value.
	 * @param mixed $value     New value.
	 */
	public static function option_updated( $old_value, $value ): void {
		if ( ! Settings::is_network() ) {
			self::compare( $old_value, $value );
		}
	}

	/**
	 * Network settings stored for the first time.
	 *
	 * @param string $option Option name.
	 * @param mixed  $value  New value.
	 */
	public static function site_option_added( $option, $value ): void {
		if ( Settings::is_network() ) {
			self::compare( array(), $value );
		}
	}

	/**
	 * Network settings saved.
	 *
	 * @param string $option    Option name.
	 * @param mixed  $value     New value.
	 * @param mixed  $old_value Old value.
	 */
	public static function site_option_updated( $option, $value, $old_value ): void {
		if ( Settings::is_network() ) {
			self::compare( $old_value, $value );
		}
	}

	/**
	 * This plugin is being deactivated.
	 */
	public static function deactivated(): void {
		self::emit( 'plugin_deactivated' );
	}

	/**
	 * Fire protection_off for each protection a settings save weakened.
	 *
	 * @param mixed $old_value Stored settings before.
	 * @param mixed $value     Stored settings after.
	 */
	public static function compare( $old_value, $value ): void {
		foreach ( self::switched_off( is_array( $old_value ) ? $old_value : array(), is_array( $value ) ? $value : array(), Settings::defaults() ) as $key ) {
			if ( 'firewall_mode' === $key && SelfCheck::undoing() ) {
				continue;
			}
			self::emit( 'protection_off', array( 'key' => $key ) );
		}
	}

	/**
	 * Protections that rank lower after a save. Missing keys count as their default.
	 *
	 * @param array<string,mixed> $before   Stored settings before.
	 * @param array<string,mixed> $after    Stored settings after.
	 * @param array<string,mixed> $defaults Setting defaults.
	 * @return string[]
	 */
	public static function switched_off( array $before, array $after, array $defaults ): array {
		$before = array_merge( $defaults, $before );
		$after  = array_merge( $defaults, $after );
		$off    = array();
		foreach ( self::PROTECTIONS as $key => $kind ) {
			if ( ! array_key_exists( $key, $before ) && ! array_key_exists( $key, $after ) ) {
				continue;
			}
			if ( self::rank( $kind, $after[ $key ] ?? null ) < self::rank( $kind, $before[ $key ] ?? null ) ) {
				$off[] = $key;
			}
		}
		// Taking the CAPTCHA off one form while it stays on for others weakens it too.
		if ( ! empty( $before['captcha_on'] ) && ! empty( $after['captcha_on'] ) && array_diff( (array) ( $before['captcha_forms'] ?? array() ), (array) ( $after['captcha_forms'] ?? array() ) ) ) {
			$off[] = 'captcha_on';
		}
		return $off;
	}

	/**
	 * How strong a protection setting is.
	 *
	 * @param string|array<string,int> $kind  Kind from PROTECTIONS.
	 * @param mixed                    $value Setting value.
	 */
	private static function rank( $kind, $value ): int {
		if ( is_array( $kind ) ) {
			return is_string( $value ) ? (int) ( $kind[ $value ] ?? 0 ) : 0;
		}
		if ( 'schedule' === $kind ) {
			return is_string( $value ) && '' !== $value && 'off' !== $value ? 1 : 0;
		}
		return empty( $value ) ? 0 : 1;
	}

	/**
	 * Lockouts counted so far.
	 *
	 * @return array{count:int,since:int}
	 */
	private static function lockouts(): array {
		$state = is_multisite() ? get_site_option( self::LOCKOUTS, array() ) : get_option( self::LOCKOUTS, array() );
		$state = is_array( $state ) ? $state : array();
		return array(
			'count' => max( 0, (int) ( $state['count'] ?? 0 ) ),
			'since' => (int) ( $state['since'] ?? 0 ),
		);
	}

	/**
	 * Save or clear the lockout count. Not autoloaded.
	 *
	 * @param array{count:int,since:int}|null $state State, or null to clear.
	 */
	private static function save_lockouts( ?array $state ): void {
		if ( is_multisite() ) {
			if ( null === $state ) {
				delete_site_option( self::LOCKOUTS );
			} else {
				update_site_option( self::LOCKOUTS, $state );
			}
			return;
		}
		if ( null === $state ) {
			delete_option( self::LOCKOUTS );
		} elseif ( false === get_option( self::LOCKOUTS ) ) {
			add_option( self::LOCKOUTS, $state, '', false );
		} else {
			update_option( self::LOCKOUTS, $state, false );
		}
	}
}
