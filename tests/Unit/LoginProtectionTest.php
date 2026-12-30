<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Login\Protection;
use SWPH\Request;
use SWPH\Settings;
use SWPH\Tests\TestCase;

class LoginProtectionTest extends TestCase {

	private $transients = array();
	private $cache      = array();
	private $events     = array();
	private $settings   = array();
	private $users      = array();

	protected function set_up() {
		parent::set_up();
		foreach ( array( 'MINUTE_IN_SECONDS' => 60, 'HOUR_IN_SECONDS' => 3600, 'DAY_IN_SECONDS' => 86400, 'WEEK_IN_SECONDS' => 604800, 'YEAR_IN_SECONDS' => 31536000 ) as $c => $v ) {
			if ( ! defined( $c ) ) {
				define( $c, $v );
			}
		}
		Settings::flush();
		$this->transients = $this->cache = $this->events = $this->settings = $this->users = array();
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		$_COOKIE                = array();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'get_option' )->alias( function () { return $this->settings; } );
		Functions\when( 'apply_filters' )->alias( function ( $hook, $value ) {
			return 'swph_setting_defaults' === $hook ? Protection::defaults( $value ) : $value;
		} );
		Functions\when( 'get_site_transient' )->alias( function ( $k ) { return $this->transients[ $k ] ?? false; } );
		Functions\when( 'set_site_transient' )->alias( function ( $k, $v ) { $this->transients[ $k ] = $v; return true; } );
		Functions\when( 'wp_using_ext_object_cache' )->justReturn( true );
		Functions\when( 'wp_cache_add' )->alias( function ( $k, $v ) { if ( isset( $this->cache[ $k ] ) ) { return false; } $this->cache[ $k ] = $v; return true; } );
		Functions\when( 'wp_cache_incr' )->alias( function ( $k, $n ) { $this->cache[ $k ] = ( $this->cache[ $k ] ?? 0 ) + $n; return $this->cache[ $k ]; } );
		Functions\when( 'wp_cache_get' )->alias( function ( $k ) { return $this->cache[ $k ] ?? false; } );
		Functions\when( 'wp_cache_delete' )->alias( function ( $k ) { unset( $this->cache[ $k ] ); return true; } );
		Functions\when( 'do_action' )->alias( function ( ...$args ) { $this->events[] = $args; } );
		Functions\when( 'wp_salt' )->justReturn( 'salt' );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( '__' )->returnArg();
		Functions\when( 'is_email' )->alias( function ( $e ) { return false !== strpos( $e, '@' ); } );
		Functions\when( 'get_user_by' )->alias( function ( $field, $value ) { return $this->users[ $field . ':' . $value ] ?? false; } );
		Functions\when( 'get_user_meta' )->justReturn( 'devicesalt' );
		Functions\when( 'wp_check_password' )->justReturn( false );
		Functions\when( 'wp_hash_password' )->justReturn( '$hash' );
		Functions\when( 'wp_generate_password' )->justReturn( 'random' );
		Functions\when( 'home_url' )->justReturn( 'https://example.com' );
		Functions\when( 'is_ssl' )->justReturn( true );
	}

	private function add_user( $id, $login, $email ) {
		$u             = \Mockery::mock( 'WP_User' );
		$u->ID         = $id;
		$this->users[ 'login:' . $login ] = $u;
		$this->users[ 'email:' . $email ] = $u;
		return $u;
	}

	private function fail_times( Protection $p, $n, $username = 'alice' ) {
		for ( $i = 0; $i < $n; $i++ ) {
			$p->record_failure( $username, new \WP_Error( 'incorrect_password', 'x' ) );
		}
	}

	public function test_ip_lock_after_max_attempts_refuses_even_the_right_password() {
		$u = $this->add_user( 7, 'alice', 'alice@example.com' );
		$p = new Protection();
		$this->fail_times( $p, 5 );
		$result = $p->enforce( $u, 'alice', 'right' );
		$this->assertSame( 'swph_locked_out', $result->get_error_code() );
		$this->assertSame( 'swph_lockout', $this->events[0][0] );
	}

	public function test_attacker_cannot_lock_out_owner_with_device_cookie() {
		$u = $this->add_user( 7, 'alice', 'alice@example.com' );
		$p = new Protection();
		for ( $i = 0; $i < 25; $i++ ) {
			$_SERVER['REMOTE_ADDR'] = '198.51.100.' . $i;
			$p->record_failure( 'alice', new \WP_Error( 'incorrect_password', 'x' ) );
		}
		$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
		// A new browser is refused...
		$this->assertInstanceOf( \WP_Error::class, $p->enforce( $u, 'alice', 'right' ) );
		// ...but the owner's known device gets in.
		$sig = hash_hmac( 'sha256', '7|tok|devicesalt', 'salt' );
		$_COOKIE[ 'swph_device_' . md5( 'https://example.com' ) ] = '7|tok|' . $sig;
		Functions\when( 'home_url' )->justReturn( 'https://example.com' );
		$this->assertSame( $u, $p->enforce( $u, 'alice', 'right' ) );
	}

	public function test_forged_device_cookie_is_rejected() {
		$u = $this->add_user( 7, 'alice', 'alice@example.com' );
		Functions\when( 'home_url' )->justReturn( 'https://example.com' );
		$p = new Protection();
		for ( $i = 0; $i < 25; $i++ ) {
			$_SERVER['REMOTE_ADDR'] = '198.51.100.' . $i;
			$p->record_failure( 'alice@example.com', null );
		}
		$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
		$_COOKIE[ 'swph_device_' . md5( 'https://example.com' ) ] = '7|tok|forged';
		$this->assertInstanceOf( \WP_Error::class, $p->enforce( $u, 'alice', 'right' ) );
	}

	public function test_login_and_email_share_one_account_counter() {
		$u = $this->add_user( 7, 'alice', 'alice@example.com' );
		Functions\when( 'home_url' )->justReturn( 'https://example.com' );
		$p = new Protection();
		for ( $i = 0; $i < 20; $i++ ) {
			$_SERVER['REMOTE_ADDR'] = '198.51.100.' . $i;
			$p->record_failure( 0 === $i % 2 ? 'alice' : 'alice@example.com', null );
		}
		$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
		$this->assertInstanceOf( \WP_Error::class, $p->enforce( $u, 'alice', 'right' ) );
	}

	public function test_unknown_usernames_get_no_account_counter() {
		$p = new Protection();
		for ( $i = 0; $i < 3; $i++ ) {
			$_SERVER['REMOTE_ADDR'] = '198.51.100.' . $i;
			$p->record_failure( 'nobody' . $i, null );
		}
		$this->assertCount( 3, $this->cache );
	}

	public function test_failures_during_lockout_are_not_counted() {
		$this->add_user( 7, 'alice', 'alice@example.com' );
		$p = new Protection();
		$this->fail_times( $p, 5 );
		$before = $this->cache;
		$p->record_failure( 'alice', new \WP_Error( 'swph_locked_out', 'x' ) );
		$this->assertSame( $before, $this->cache );
	}

	public function test_own_login_does_not_reset_ip_counter() {
		$mine = $this->add_user( 8, 'mallory', 'm@example.com' );
		$p = new Protection();
		$this->fail_times( $p, 4, 'nobody' );
		$p->record_success( 'mallory', $mine );
		$this->fail_times( $p, 1, 'nobody' );
		$this->assertGreaterThan( 0, $p->locked_for( $this->ip_key_for( '203.0.113.9' ) ) );
	}

	private function ip_key_for( $ip ) {
		return 'i' . substr( hash_hmac( 'sha256', Request::limit_key( $ip ), 'salt' ), 0, 24 );
	}

	public function test_bait_name_counts_triple() {
		$p = new Protection();
		$p->record_failure( 'admin', null );
		$this->assertSame( 0, $p->locked_for( $this->ip_key_for( '203.0.113.9' ) ) );
		$p->record_failure( 'admin', null );
		$this->assertGreaterThan( 0, $p->locked_for( $this->ip_key_for( '203.0.113.9' ) ) );
	}

	public function test_lockouts_double_then_reset_after_a_quiet_day() {
		$p = new Protection();
		$this->fail_times( $p, 5, 'x' );
		$first = $p->locked_for( $this->ip_key_for( '203.0.113.9' ) );
		$k     = 'swph_lock_' . $this->ip_key_for( '203.0.113.9' );
		$this->transients[ $k ]['until'] = time() - 1;
		$this->fail_times( $p, 5, 'x' );
		$this->assertGreaterThanOrEqual( $first * 2 - 1, $p->locked_for( $this->ip_key_for( '203.0.113.9' ) ) );
		$this->transients[ $k ]['until'] = time() - 2 * DAY_IN_SECONDS;
		$this->fail_times( $p, 5, 'x' );
		$this->assertLessThanOrEqual( $first, $p->locked_for( $this->ip_key_for( '203.0.113.9' ) ) );
	}

	public function test_ipv6_grouped_by_64() {
		$p = new Protection();
		for ( $i = 1; $i <= 5; $i++ ) {
			$_SERVER['REMOTE_ADDR'] = '2001:db8:1:2::' . dechex( $i );
			$p->record_failure( 'x', null );
		}
		$this->assertGreaterThan( 0, $p->locked_for( $this->ip_key_for( '2001:db8:1:2::ffff' ) ) );
		$this->assertSame( '192.0.2.5', Request::limit_key( '::ffff:192.0.2.5' ) );
	}

	public function test_allowlisted_ip_is_never_counted() {
		$this->settings = array( 'login_allowlist' => array( '203.0.113.0/24' ) );
		$p              = new Protection();
		$this->fail_times( $p, 10 );
		$this->assertSame( array(), $this->cache );
	}

	public function test_malformed_cidr_never_matches() {
		foreach ( array( '10.0.0.0/abc', '1.2.3.4/', 'x/-5', '0.0.0.0/0', '1.2.3.4/33' ) as $bad ) {
			$this->assertFalse( Request::ip_in( '8.8.8.8', array( $bad ) ), $bad );
		}
		$this->assertTrue( Request::ip_in( '10.1.2.3', array( '10.0.0.0/8' ) ) );
		$this->assertTrue( Request::ip_in( '2001:db8::1', array( '2001:db8::/32' ) ) );
		$this->assertTrue( Request::ip_in( '192.168.1.130', array( '192.168.1.128/25' ) ) );
		$this->assertFalse( Request::ip_in( '192.168.1.127', array( '192.168.1.128/25' ) ) );
	}

	public function test_proxy_header_needs_trusted_proxy() {
		$_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4';
		$this->settings                  = array( 'ip_header' => 'HTTP_X_FORWARDED_FOR' );
		Settings::flush();
		$this->assertSame( '203.0.113.9', Request::ip() );

		$this->settings = array( 'ip_header' => 'HTTP_X_FORWARDED_FOR', 'trusted_proxies' => array( '203.0.113.0/24' ) );
		Settings::flush();
		// Client spoofs a leading entry; the proxy appended the real address.
		$_SERVER['HTTP_X_FORWARDED_FOR'] = '10.0.0.1, 198.51.100.7';
		$this->assertSame( '198.51.100.7', Request::ip() );
		unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );
	}

	public function test_generic_error_and_timing_check() {
		$checked = 0;
		Functions\when( 'wp_check_password' )->alias( function () use ( &$checked ) { $checked++; return false; } );
		$p      = new Protection();
		$result = $p->enforce( new \WP_Error( 'invalid_username', 'Unknown username' ), 'nobody', 'x' );
		$this->assertSame( 'swph_invalid_login', $result->get_error_code() );
		$this->assertSame( 1, $checked );
	}

	public function test_lost_password_for_a_missing_account_gets_the_generic_message() {
		$p      = new Protection();
		$result = $p->generic_lostpassword_errors( new \WP_Error( 'invalidcombo', 'There is no account with that username or email address.' ) );
		$this->assertSame( array( 'swph_lost_password' ), $result->get_error_codes() );
		$this->assertSame( 'If an account exists for that username or email, we\'ve sent a link to reset the password.', $result->get_error_message() );
	}

	public function test_lost_password_for_an_existing_account_is_unchanged() {
		$p      = new Protection();
		$errors = new \WP_Error();
		$this->assertSame( $errors, $p->generic_lostpassword_errors( $errors ) );
		$this->assertSame( array(), $errors->get_error_codes() );
	}

	public function test_lost_password_with_empty_input_keeps_cores_message() {
		$p      = new Protection();
		$result = $p->generic_lostpassword_errors( new \WP_Error( 'empty_username', 'Please enter a username or email address.' ) );
		$this->assertSame( array( 'empty_username' ), $result->get_error_codes() );
	}

	public function test_lost_password_stays_specific_when_generic_errors_are_off() {
		$this->settings = array( 'login_generic_error' => false );
		Settings::flush();
		$p      = new Protection();
		$result = $p->generic_lostpassword_errors( new \WP_Error( 'invalidcombo', 'There is no account with that username or email address.' ) );
		$this->assertSame( array( 'invalidcombo' ), $result->get_error_codes() );
	}

	public function test_app_password_over_rest_refused_when_ip_locked() {
		$p = new Protection();
		$this->fail_times( $p, 5, 'x' );
		$error = new \WP_Error();
		$p->enforce_app_password( $error );
		$this->assertSame( 'swph_locked_out', $error->get_error_code() );
	}
}
