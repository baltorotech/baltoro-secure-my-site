<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Alerts\Events;
use SWPH\Settings;
use SWPH\Tests\TestCase;

class AlertsEventsTest extends TestCase {

	private $events     = array();
	private $options    = array();
	private $transients = array();
	private $scheduled  = array();

	protected function set_up() {
		parent::set_up();
		Settings::flush();
		$this->events = $this->options = $this->transients = $this->scheduled = array();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'do_action' )->alias( function ( $hook, ...$args ) {
			if ( 'swph_security_event' === $hook ) {
				$this->events[] = $args;
			}
		} );
		Functions\when( 'apply_filters' )->alias( function ( $hook, $value ) {
			return 'swph_setting_defaults' === $hook ? array_merge( $value, array( 'module_login' => true, 'firewall_mode' => 'off', 'xmlrpc_mode' => 'on', 'malware_schedule' => 'off', 'login_max_attempts' => 5 ) ) : $value;
		} );
		Functions\when( 'get_option' )->alias( function ( $k, $d = false ) { return $this->options[ $k ] ?? $d; } );
		Functions\when( 'add_option' )->alias( function ( $k, $v ) { $this->options[ $k ] = $v; return true; } );
		Functions\when( 'update_option' )->alias( function ( $k, $v ) { $this->options[ $k ] = $v; return true; } );
		Functions\when( 'delete_option' )->alias( function ( $k ) { unset( $this->options[ $k ] ); return true; } );
		Functions\when( 'get_site_transient' )->alias( function ( $k ) { return $this->transients[ $k ] ?? false; } );
		Functions\when( 'set_site_transient' )->alias( function ( $k, $v ) { $this->transients[ $k ] = $v; return true; } );
		Functions\when( 'wp_next_scheduled' )->alias( function ( $hook ) { return $this->scheduled[ $hook ] ?? false; } );
		Functions\when( 'wp_schedule_single_event' )->alias( function ( $t, $hook ) { $this->scheduled[ $hook ] = $t; return true; } );
		Functions\when( 'sanitize_key' )->alias( function ( $k ) { return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $k ) ); } );
	}

	public function test_malware_found_only_with_findings() {
		Events::malware_done( array() );
		$this->assertSame( array(), $this->events );
		Events::malware_done( array( array( 'path' => 'a.php' ), array( 'path' => 'b.php' ), array( 'path' => '.user.ini', 'sig' => 'mw-base-prepend', 'severity' => 'medium' ) ) );
		$this->assertSame( array( array( 'malware_found', array( 'count' => 2 ) ) ), $this->events );
	}

	public function test_gate_held_sends_roles_only() {
		Events::gate_held( array( 'administrator', 'Shop Manager<script>', 'administrator' ) );
		$this->assertSame(
			array(
				array( 'admin_created', array( 'role' => 'administrator' ) ),
				array( 'admin_created', array( 'role' => 'shopmanagerscript' ) ),
			),
			$this->events
		);
	}

	public function test_protection_off_compares_old_and_new() {
		Events::option_updated(
			array( 'module_login' => true, 'firewall_mode' => 'on', 'xmlrpc_mode' => 'off', 'malware_schedule' => 'daily' ),
			array( 'module_login' => false, 'firewall_mode' => 'log', 'xmlrpc_mode' => 'off', 'malware_schedule' => 'weekly', 'login_max_attempts' => 50 )
		);
		$this->assertSame(
			array(
				array( 'protection_off', array( 'key' => 'module_login' ) ),
				array( 'protection_off', array( 'key' => 'firewall_mode' ) ),
			),
			$this->events
		);
	}

	public function test_switching_on_or_reset_from_defaults_is_quiet() {
		Events::option_updated( array(), array( 'firewall_mode' => 'on', 'xmlrpc_mode' => 'limited' ) );
		Events::option_added( 'swph_settings', array( 'module_login' => true ) );
		$this->assertSame( array(), $this->events );
		// A reset stores an empty array, so anything stronger than its default counts as off.
		Events::option_updated( array( 'xmlrpc_mode' => 'limited', 'module_login' => true ), array() );
		$this->assertSame( array( array( 'protection_off', array( 'key' => 'xmlrpc_mode' ) ) ), $this->events );
	}

	public function test_network_hooks_follow_activation_mode() {
		Events::site_option_updated( 'swph_settings', array( 'module_login' => false ), array( 'module_login' => true ) );
		$this->assertSame( array(), $this->events, 'Single site ignores the network option.' );
		Events::option_added( 'swph_settings', array( 'malware_schedule' => 'off', 'module_login' => false ) );
		$this->assertSame( array( array( 'protection_off', array( 'key' => 'module_login' ) ) ), $this->events );
	}

	public function test_attack_spike_needs_fifty_blocks_and_fires_once_an_hour() {
		$now     = time();
		$entries = array();
		for ( $i = 0; $i < 49; $i++ ) {
			$entries[] = array( 't' => $now - 30, 'action' => 'blocked' );
		}
		$entries[] = array( 't' => $now - 30, 'action' => 'logged' );
		$entries[] = array( 't' => $now - 700, 'action' => 'blocked' );
		$this->options['swph_firewall_log'] = array( 'entries' => $entries, 'days' => array() );
		Events::firewall_blocked();
		$this->assertSame( array(), $this->events );

		$this->options['swph_firewall_log']['entries'][] = array( 't' => $now, 'action' => 'blocked' );
		Events::firewall_blocked();
		Events::firewall_blocked();
		$this->assertSame( array( array( 'attack_spike', array( 'blocked' => 50, 'minutes' => 10 ) ) ), $this->events );
	}

	public function test_lockouts_roll_up_hourly() {
		Events::lockout();
		Events::lockout();
		Events::lockout();
		$this->assertSame( array(), $this->events );
		$this->assertArrayHasKey( Events::LOCKOUTS_HOOK, $this->scheduled );
		Events::lockouts_rollup();
		$this->assertSame( array( array( 'login_lockouts', array( 'count' => 3 ) ) ), $this->events );
		Events::lockouts_rollup();
		$this->assertCount( 1, $this->events, 'Nothing new to report.' );
	}

	public function test_old_lockouts_are_reported_when_the_cron_missed() {
		$this->options[ Events::LOCKOUTS ] = array( 'count' => 4, 'since' => time() - 2 * 3600 );
		Events::lockout();
		$this->assertSame( array( array( 'login_lockouts', array( 'count' => 4 ) ) ), $this->events );
		$this->assertSame( 1, $this->options[ Events::LOCKOUTS ]['count'] );
	}

	public function test_deactivation() {
		Events::deactivated();
		$this->assertSame( array( array( 'plugin_deactivated', array() ) ), $this->events );
	}
}
