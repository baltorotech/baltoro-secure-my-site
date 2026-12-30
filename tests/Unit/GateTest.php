<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Gate\Gate;
use SWPH\Tests\TestCase;

class GateTest extends TestCase {

	private $site  = array();
	private $users = array();
	private $roles;
	private $meta = array();

	protected function set_up() {
		parent::set_up();
		if ( ! defined( 'HOUR_IN_SECONDS' ) ) {
			define( 'HOUR_IN_SECONDS', 3600 );
		}
		require_once dirname( __DIR__, 2 ) . '/mu-plugin/gate/swph-gate.php';
		$this->site  = array();
		$this->users = array();
		$this->meta  = array();
		$this->roles = new class() {
			public $roles = array(
				'administrator' => array( 'capabilities' => array( 'manage_options' => true, 'edit_users' => true, 'delete_users' => true, 'deactivate_plugins' => true, 'read' => true ) ),
				'editor'        => array( 'capabilities' => array( 'edit_others_posts' => true, 'read' => true ) ),
				'subscriber'    => array( 'capabilities' => array( 'read' => true, 'level_0' => true ) ),
				'customer'      => array( 'capabilities' => array( 'read' => true ) ),
			);
			public function is_role( $r ) {
				return isset( $this->roles[ $r ] );
			}
			public function get_role( $r ) {
				return isset( $this->roles[ $r ] ) ? (object) $this->roles[ $r ] : null;
			}
		};
		\SWPH_Gate_Enforcer::$runtime_key = str_repeat( 'k', 64 );
		\SWPH_Gate_Enforcer::flush();
		Functions\when( 'wp_roles' )->alias( function () { return $this->roles; } );
		Functions\when( 'get_site_option' )->alias( function ( $k, $d = false ) { return $this->site[ $k ] ?? $d; } );
		Functions\when( 'update_site_option' )->alias( function ( $k, $v ) { $this->site[ $k ] = $v; return true; } );
		Functions\when( 'get_current_blog_id' )->justReturn( 1 );
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'is_super_admin' )->justReturn( false );
		Functions\when( 'get_userdata' )->alias( function ( $id ) { return $this->users[ $id ] ?? false; } );
		Functions\when( 'get_user_meta' )->alias( function ( $id, $key ) { return $this->meta[ $id ][ $key ] ?? ''; } );
		Functions\when( 'update_user_meta' )->alias( function ( $id, $key, $v ) { $this->meta[ $id ][ $key ] = $v; return true; } );
		Functions\when( 'delete_user_meta' )->alias( function ( $id, $key ) { unset( $this->meta[ $id ][ $key ] ); return true; } );
	}

	protected function tear_down() {
		\SWPH_Gate_Enforcer::$runtime_key = '';
		\SWPH_Gate_Enforcer::flush();
		parent::tear_down();
	}

	private function user( $id, array $caps, $login = null ) {
		$u             = \Mockery::mock( 'WP_User' );
		$u->ID         = $id;
		$u->caps       = $caps;
		$u->user_login = $login ?? 'user' . $id;
		$u->user_registered = '2024-01-01 00:00:00';
		$u->user_pass  = '$wp$hash' . $id;
		$u->user_email = 'u' . $id . '@example.com';
		$this->users[ $id ] = $u;
		return $u;
	}

	private function arm( $owner = 1, array $approve = array() ) {
		$state = array(
			'owner'     => $owner,
			'owner_sig' => \SWPH_Gate_Enforcer::owner_sig( $this->users[ $owner ] ),
			'owner_id_sig' => \SWPH_Gate_Enforcer::owner_id_sig( $this->users[ $owner ], Gate::totp_tag( $owner ) ),
			'armed'     => 1,
			'armed_sig' => \SWPH_Gate_Enforcer::sign( 'armed|' . $owner ),
			'users'     => array(),
			'roles'     => array(),
		);
		foreach ( array( 'administrator', 'editor' ) as $role ) {
			$caps                     = \SWPH_Gate_Enforcer::role_caps( $role );
			$state['roles'][ $role ] = array( 'caps' => $caps, 'sig' => \SWPH_Gate_Enforcer::role_sig( $role, $caps ) );
		}
		foreach ( $approve as $u ) {
			$fp                              = \SWPH_Gate_Enforcer::fingerprint( $u );
			$state['users'][ '1:' . $u->ID ] = array(
				'fp'     => $fp,
				'sig'    => \SWPH_Gate_Enforcer::approval_sig( $u, $fp ),
				'id_sig' => \SWPH_Gate_Enforcer::approval_id_sig( $u, $fp, Gate::totp_tag( $u->ID ) ),
			);
		}
		$this->site[ \SWPH_Gate_Enforcer::OPTION ] = $state;
		\SWPH_Gate_Enforcer::flush();
	}

	private function can( $user_id, $cap = 'manage_options', $meta = null, array $args = array() ) {
		return \SWPH_Gate_Enforcer::map( array( $cap ), $meta ?? $cap, $user_id, $args ) !== array( 'do_not_allow' );
	}

	public function test_signing_key_is_never_read_from_the_database() {
		\SWPH_Gate_Enforcer::$runtime_key = '';
		$this->site['swph_gate_key']       = str_repeat( 'd', 64 );
		$this->site['swph_gate']           = array( 'armed' => 1, 'owner' => 1, 'armed_sig' => hash_hmac( 'sha256', 'swph-gate|armed|1', str_repeat( 'd', 64 ) ) );
		\SWPH_Gate_Enforcer::flush();
		$this->assertSame( '', \SWPH_Gate_Enforcer::key() );
		$this->assertFalse( \SWPH_Gate_Enforcer::armed() );
	}

	public function test_nothing_is_blocked_before_approvals_are_on() {
		$this->user( 2, array( 'administrator' => true ) );
		$this->assertFalse( \SWPH_Gate_Enforcer::armed() );
		$this->assertTrue( $this->can( 2 ) );
	}

	public function test_new_admin_gets_nothing_until_approved() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->user( 2, array( 'administrator' => true ) );
		$this->arm();
		$this->assertTrue( $this->can( 1 ), 'owner keeps powers' );
		$this->assertFalse( $this->can( 2 ) );
		$this->assertTrue( $this->can( 2, 'read' ), 'basic access stays' );
	}

	public function test_approved_admin_keeps_powers() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->arm( 1, array( $this->user( 2, array( 'administrator' => true ) ) ) );
		$this->assertTrue( $this->can( 2 ) );
	}

	public function test_approval_lapses_when_powers_change() {
		$this->user( 1, array( 'administrator' => true ) );
		$editor = $this->user( 2, array( 'editor' => true ) );
		$this->arm( 1, array( $editor ) );
		$this->assertTrue( $this->can( 2, 'edit_others_posts' ) );
		// Promoted by any route, including a direct database write.
		$editor->caps = array( 'administrator' => true );
		\SWPH_Gate_Enforcer::flush();
		$this->assertFalse( $this->can( 2 ) );
	}

	public function test_an_approval_cannot_be_copied_to_another_account() {
		$this->user( 1, array( 'administrator' => true ) );
		$good = $this->user( 2, array( 'administrator' => true ) );
		$this->user( 3, array( 'administrator' => true ) );
		$this->arm( 1, array( $good ) );
		$this->site[ \SWPH_Gate_Enforcer::OPTION ]['users']['1:3'] = $this->site[ \SWPH_Gate_Enforcer::OPTION ]['users']['1:2'];
		\SWPH_Gate_Enforcer::flush();
		$this->assertFalse( $this->can( 3 ) );
	}

	public function test_new_capabilities_on_an_approved_role_are_held() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->arm( 1, array( $this->user( 2, array( 'editor' => true ) ) ) );
		$this->roles->roles['editor']['capabilities']['install_plugins'] = true;
		\SWPH_Gate_Enforcer::flush();
		$this->assertTrue( $this->can( 2, 'edit_others_posts' ), 'old powers stay' );
		$this->assertFalse( $this->can( 2, 'install_plugins' ) );
		$this->assertTrue( $this->can( 1, 'install_plugins' ), 'owner is not limited' );
	}

	public function test_password_or_email_changed_in_the_database_voids_approval() {
		$this->user( 1, array( 'administrator' => true ) );
		$admin = $this->user( 2, array( 'administrator' => true ) );
		$this->arm( 1, array( $admin ) );
		$admin->user_pass = '$wp$attacker';
		\SWPH_Gate_Enforcer::flush();
		$this->assertFalse( $this->can( 2 ) );

		$owner             = $this->users[1];
		$owner->user_email = 'attacker@example.net';
		\SWPH_Gate_Enforcer::flush();
		$this->assertSame( 0, \SWPH_Gate_Enforcer::owner() );
	}

	public function test_only_the_owner_can_touch_the_owner_account_or_switch_the_plugin_off() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->arm( 1, array( $this->user( 2, array( 'administrator' => true ) ) ) );
		$this->assertFalse( $this->can( 2, 'edit_users', 'edit_user', array( 1 ) ) );
		$this->assertFalse( $this->can( 2, 'delete_users', 'delete_user', array( 1 ) ) );
		$this->assertTrue( $this->can( 2, 'edit_users', 'edit_user', array( 3 ) ) );
		$this->assertFalse( $this->can( 2, 'deactivate_plugins', 'deactivate_plugin', array( 'baltoro-secure-my-site/baltoro-secure-my-site.php' ) ) );
		$this->assertTrue( $this->can( 2, 'deactivate_plugins', 'deactivate_plugin', array( 'akismet/akismet.php' ) ) );
		$this->assertTrue( $this->can( 1, 'deactivate_plugins', 'deactivate_plugin', array( 'baltoro-secure-my-site/baltoro-secure-my-site.php' ) ) );
	}

	private function enrol( $id ) {
		$secret = \SWPH\TwoFactor\Account::pending_secret( $id );
		$this->assertTrue( \SWPH\TwoFactor\Account::confirm_totp( $id, \SWPH\TwoFactor\Totp::code( $secret, intdiv( time(), 30 ) ) ) );
	}

	public function test_takeover_with_a_new_authenticator_cannot_renew_the_owner() {
		$owner = $this->user( 1, array( 'administrator' => true ) );
		$this->enrol( 1 );
		$this->arm();
		// Database write: new password and email, authenticator deleted.
		$owner->user_pass  = '$wp$attacker';
		$owner->user_email = 'attacker@example.net';
		unset( $this->meta[1] );
		\SWPH_Gate_Enforcer::flush();
		// The attacker logs in by email code and sets up their own app, then logs in with it.
		$this->enrol( 1 );
		( new Gate() )->resign_after_login( $owner, 'totp' );
		$this->assertSame( 0, \SWPH_Gate_Enforcer::owner() );
	}

	public function test_owner_can_switch_phones_while_signatures_hold() {
		$owner = $this->user( 1, array( 'administrator' => true ) );
		$this->enrol( 1 );
		$this->arm();
		$gate = new Gate();
		$gate->before_totp_change( 1 );
		unset( $this->meta[1] );
		$this->enrol( 1 );
		$gate->after_totp_change( 1 );
		// A later password reset can still be renewed with the new phone.
		$owner->user_pass = '$wp$newhash';
		\SWPH_Gate_Enforcer::flush();
		$gate->resign_after_login( $owner, 'totp' );
		$this->assertSame( 1, \SWPH_Gate_Enforcer::owner() );
	}

	public function test_authenticator_login_renews_the_real_owner_after_a_password_reset() {
		$owner = $this->user( 1, array( 'administrator' => true ) );
		$this->enrol( 1 );
		$this->arm();
		$owner->user_pass = '$wp$newhash';
		\SWPH_Gate_Enforcer::flush();
		$this->assertSame( 0, \SWPH_Gate_Enforcer::owner() );
		( new Gate() )->resign_after_login( $owner, 'totp' );
		$this->assertSame( 1, \SWPH_Gate_Enforcer::owner() );
	}

	public function test_authenticator_login_renews_an_approved_admin_after_a_password_reset() {
		$this->user( 1, array( 'administrator' => true ) );
		$admin = $this->user( 2, array( 'administrator' => true ) );
		$this->arm( 1, array( $admin ) );
		$admin->user_pass = '$wp$newhash';
		\SWPH_Gate_Enforcer::flush();
		$this->assertFalse( $this->can( 2 ) );
		( new Gate() )->resign_after_login( $admin, 'totp' );
		$this->assertTrue( $this->can( 2 ) );
	}

	public function test_database_attacker_cannot_become_owner_by_logging_in() {
		$this->user( 1, array( 'administrator' => true ) );
		$attacker = $this->user( 7, array( 'subscriber' => true ) );
		$this->arm();
		$this->site[ \SWPH_Gate_Enforcer::OPTION ]['owner'] = 7;
		\SWPH_Gate_Enforcer::flush();
		( new Gate() )->resign_after_login( $attacker, 'totp' );
		$this->assertSame( 0, \SWPH_Gate_Enforcer::owner() );
	}

	public function test_database_attacker_cannot_forge_an_approval_by_logging_in() {
		$this->user( 1, array( 'administrator' => true ) );
		$attacker = $this->user( 7, array( 'administrator' => true ) );
		$this->arm();
		$this->site[ \SWPH_Gate_Enforcer::OPTION ]['users']['1:7'] = array( 'fp' => \SWPH_Gate_Enforcer::fingerprint( $attacker ), 'sig' => 'x', 'id_sig' => 'y' );
		\SWPH_Gate_Enforcer::flush();
		( new Gate() )->resign_after_login( $attacker, 'totp' );
		$this->assertFalse( $this->can( 7 ) );
	}

	public function test_multisite_is_not_enforced_yet() {
		Functions\when( 'is_multisite' )->justReturn( true );
		$this->user( 1, array( 'administrator' => true ) );
		$this->arm();
		$this->assertFalse( \SWPH_Gate_Enforcer::armed() );
	}

	public function test_forged_owner_is_not_trusted() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->user( 9, array( 'administrator' => true ) );
		$this->arm();
		$this->site[ \SWPH_Gate_Enforcer::OPTION ]['owner'] = 9;
		\SWPH_Gate_Enforcer::flush();
		$this->assertSame( 0, \SWPH_Gate_Enforcer::owner() );
		$this->assertFalse( \SWPH_Gate_Enforcer::approved( $this->users[9] ) );
	}

	public function test_subscribers_and_customers_pass_automatically() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->user( 4, array( 'subscriber' => true ) );
		$this->user( 5, array( 'customer' => true ) );
		$this->arm();
		$this->assertTrue( $this->can( 4, 'read' ) );
		$this->assertSame( '', \SWPH_Gate_Enforcer::fingerprint( $this->users[5] ) );
	}

	public function test_extra_capabilities_on_a_subscriber_need_approval() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->user( 4, array( 'subscriber' => true, 'edit_users' => true ) );
		$this->arm();
		$this->assertFalse( $this->can( 4, 'edit_users' ) );
	}

	public function test_a_tampered_subscriber_role_counts_as_powers() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->user( 4, array( 'subscriber' => true ) );
		$this->arm();
		$this->roles->roles['subscriber']['capabilities']['manage_options'] = true;
		\SWPH_Gate_Enforcer::flush();
		$this->assertFalse( $this->can( 4 ) );
	}

	public function test_open_registration_cannot_hand_out_admin() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->arm();
		$gate = new Gate();
		$this->assertSame( 'subscriber', $gate->default_role( 'administrator' ) );
		$this->assertSame( 'customer', $gate->default_role( 'customer' ) );
	}

	public function test_database_key_without_armed_flag_is_off() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->arm();
		unset( $this->site[ \SWPH_Gate_Enforcer::OPTION ]['armed_sig'] );
		$this->assertFalse( \SWPH_Gate_Enforcer::armed() );
	}

	public function test_owner_can_be_named_on_a_site_that_never_had_one() {
		$this->assertTrue( Gate::can_claim() );
	}

	public function test_approved_admin_cannot_claim_ownership_when_the_owner_signature_breaks() {
		$owner = $this->user( 1, array( 'administrator' => true ) );
		$this->arm( 1, array( $this->user( 2, array( 'administrator' => true ) ) ) );
		$owner->user_pass = '$wp$changed-in-the-database';
		\SWPH_Gate_Enforcer::flush();
		$this->assertSame( 0, \SWPH_Gate_Enforcer::owner(), 'owner signature no longer holds' );
		$this->assertTrue( $this->can( 2 ), 'the approved admin still has powers' );
		$this->assertFalse( Gate::can_claim() );
	}

	public function test_owner_cannot_be_named_again_after_the_key_is_lost() {
		$this->user( 1, array( 'administrator' => true ) );
		$this->arm();
		\SWPH_Gate_Enforcer::$runtime_key = '';
		\SWPH_Gate_Enforcer::flush();
		$this->assertFalse( \SWPH_Gate_Enforcer::armed() );
		$this->assertFalse( Gate::can_claim(), 'a stored owner still needs recovery mode' );
	}

	public function test_held_accounts_fire_an_event_with_roles_only() {
		$this->user( 1, array( 'administrator' => true ) );
		$held        = $this->user( 2, array( 'administrator' => true ), 'mallory' );
		$held->roles = array( 'administrator' );
		$this->arm();
		$fired = array();
		Functions\when( 'do_action' )->alias( function ( $hook, ...$args ) use ( &$fired ) { $fired[] = array( $hook, $args ); } );
		Functions\when( 'wp_mail' )->justReturn( true );
		Functions\when( 'get_bloginfo' )->justReturn( 'Site' );
		Functions\when( 'wp_specialchars_decode' )->returnArg();
		Functions\when( '__' )->returnArg();
		Functions\when( 'admin_url' )->justReturn( 'https://example.com/wp-admin/' );
		Functions\when( 'is_plugin_active_for_network' )->justReturn( false );
		$gate = new Gate();
		$gate->note_change( 2 );
		$gate->send_notice();
		$this->assertSame( array( array( 'swph_gate_held', array( array( 'administrator' ), array( 2 ) ) ) ), $fired );
	}

	public function test_a_password_reset_is_noted_for_the_right_account() {
		$user     = $this->user( 7, array( 'subscriber' => true ) );
		$gate     = new Gate();
		$property = new \ReflectionProperty( Gate::class, 'changed' );
		if ( PHP_VERSION_ID < 80100 ) {
			$property->setAccessible( true );
		}
		$gate->note_change( $user );
		$this->assertSame( array( 7 ), $property->getValue( $gate ) );
	}
}
