<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Login\LeakedPasswords;
use SWPH\Login\Protection;
use SWPH\Settings;
use SWPH\Tests\TestCase;

/**
 * The leaked password check: what leaves the site, when it refuses, and that
 * an outage never locks anyone out.
 */
class LeakedPasswordsTest extends TestCase {

	private $transients = array();
	private $settings   = array();
	private $meta       = array();
	private $users      = array();
	private $requests   = array();
	private $breached   = array( 'password123' );
	private $answer     = null;
	private $caps       = array( 'edit_posts' );

	protected function set_up() {
		parent::set_up();
		foreach ( array( 'WEEK_IN_SECONDS' => 604800, 'YEAR_IN_SECONDS' => 31536000 ) as $c => $v ) {
			if ( ! defined( $c ) ) {
				define( $c, $v );
			}
		}
		Settings::flush();
		// Two-factor off unless a test turns it on.
		$this->settings         = array( 'leaked_passwords' => true, 'module_twofa' => false );
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		$_COOKIE                = array();
		$_POST                  = array();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'get_option' )->alias( function () { return $this->settings; } );
		Functions\when( 'apply_filters' )->alias( function ( $hook, $value ) {
			return 'swph_setting_defaults' === $hook ? LeakedPasswords::defaults( Protection::defaults( $value ) ) : $value;
		} );
		Functions\when( 'get_site_transient' )->alias( function ( $k ) { return $this->transients[ $k ] ?? false; } );
		Functions\when( 'set_site_transient' )->alias( function ( $k, $v ) { $this->transients[ $k ] = $v; return true; } );
		Functions\when( 'wp_salt' )->justReturn( 'salt' );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->alias( function ( $v ) { return is_string( $v ) ? stripslashes( $v ) : $v; } );
		Functions\when( '__' )->returnArg();
		Functions\when( 'esc_url' )->returnArg();
		Functions\when( 'home_url' )->justReturn( 'https://example.com' );
		Functions\when( 'wp_lostpassword_url' )->justReturn( 'https://example.com/lost' );
		Functions\when( 'get_userdata' )->alias( function ( $id ) { return $this->users[ $id ] ?? false; } );
		Functions\when( 'get_user_meta' )->alias( function ( $id, $key ) { return $this->meta[ $id ][ $key ] ?? ''; } );
		Functions\when( 'update_user_meta' )->alias( function ( $id, $key, $v ) { $this->meta[ $id ][ $key ] = $v; return true; } );
		Functions\when( 'delete_user_meta' )->alias( function ( $id, $key ) { unset( $this->meta[ $id ][ $key ] ); return true; } );
		Functions\when( 'user_can' )->justReturn( false );
		Functions\when( 'wp_check_password' )->alias( function ( $password, $hash ) { return 'hash:' . $password === $hash; } );
		Functions\when( 'wp_remote_retrieve_response_code' )->alias( function ( $r ) { return $r['code']; } );
		Functions\when( 'wp_remote_retrieve_body' )->alias( function ( $r ) { return $r['body']; } );
		Functions\when( 'wp_remote_get' )->alias( function ( $url, $args ) {
			$this->requests[] = array( $url, $args );
			if ( null !== $this->answer ) {
				return $this->answer;
			}
			$prefix = substr( $url, -5 );
			// Padding rows, as the service sends them.
			$lines = array( str_repeat( '0', 34 ) . 'A:0', str_repeat( 'F', 35 ) . ':12' );
			foreach ( $this->breached as $password ) {
				$hash = strtoupper( sha1( $password ) );
				if ( substr( $hash, 0, 5 ) === $prefix ) {
					$lines[] = substr( $hash, 5 ) . ':42';
				}
			}
			return array( 'code' => 200, 'body' => implode( "\r\n", $lines ) );
		} );
	}

	protected function tear_down() {
		$_POST = $_COOKIE = array();
		Settings::flush();
		parent::tear_down();
	}

	private function user( string $password, int $id = 7 ) {
		$user               = \Mockery::mock( 'WP_User' );
		$user->ID           = $id;
		$user->user_pass    = 'hash:' . $password;
		$user->roles        = array( 'editor' );
		$user->allcaps      = array_fill_keys( $this->caps, true );
		$this->users[ $id ] = $user;
		return $user;
	}

	private function login( $user, string $password ) {
		return ( new LeakedPasswords() )->check_login( $user, 'alice', $password );
	}

	public function test_off_by_default() {
		$this->settings = array();
		$this->assertFalse( LeakedPasswords::on() );
	}

	public function test_only_five_characters_of_the_hash_leave_the_site() {
		$this->assertTrue( LeakedPasswords::is_leaked( 'password123' ) );
		$this->assertCount( 1, $this->requests );
		list( $url, $args ) = $this->requests[0];
		$hash               = strtoupper( sha1( 'password123' ) );
		$this->assertSame( 'https://api.pwnedpasswords.com/range/' . substr( $hash, 0, 5 ), $url );
		$sent = $url . json_encode( $args );
		$this->assertStringNotContainsString( substr( $hash, 0, 6 ), $sent );
		$this->assertStringNotContainsString( 'password123', $sent );
		$this->assertStringNotContainsString( 'example.com', $sent );
		$this->assertStringNotContainsString( 'WordPress/', $args['user-agent'] );
		$this->assertSame( 'true', $args['headers']['Add-Padding'] );
	}

	public function test_a_password_that_is_not_listed_or_only_padding_is_clean() {
		$this->assertFalse( LeakedPasswords::is_leaked( 'a long and unusual phrase' ) );
		$suffix = str_repeat( 'A', 35 );
		$this->assertFalse( LeakedPasswords::listed( $suffix, "$suffix:0\r\n" ) );
		$this->assertTrue( LeakedPasswords::listed( $suffix, "$suffix:10\r\n" ) );
	}

	public function test_a_slashed_password_is_recognised() {
		$this->breached = array( "it's me" );
		$this->assertTrue( LeakedPasswords::is_leaked( "it\\'s me" ) );
	}

	/** @dataProvider outages */
	public function test_an_outage_lets_people_in_and_pauses_requests( $answer ) {
		$this->answer = $answer;
		$user         = $this->user( 'password123' );
		$this->assertSame( $user, $this->login( $user, 'password123' ) );
		$this->assertSame( $user, $this->login( $user, 'password123' ) );
		$this->assertCount( 1, $this->requests, 'the second login does not wait for the service again' );
		$this->assertArrayNotHasKey( 7, $this->meta, 'an unknown answer is not remembered' );
	}

	public function outages(): array {
		return array(
			'no connection' => array( new \WP_Error( 'http_request_failed', 'timeout' ) ),
			'server error'  => array( array( 'code' => 503, 'body' => '' ) ),
			'other page'    => array( array( 'code' => 200, 'body' => '<html>blocked</html>' ) ),
		);
	}

	public function test_a_leaked_password_is_refused_on_a_new_device_and_remembered() {
		$user   = $this->user( 'password123' );
		$result = $this->login( $user, 'password123' );
		$this->assertInstanceOf( 'WP_Error', $result );
		$this->assertSame( LeakedPasswords::REFUSED, $result->get_error_code() );
		$this->login( $user, 'password123' );
		$this->assertCount( 1, $this->requests );
		$this->assertTrue( LeakedPasswords::flagged( 7 ) );
	}

	public function test_changing_the_password_clears_the_flag() {
		$this->login( $this->user( 'password123' ), 'password123' );
		$user = $this->user( 'a long and unusual phrase' );
		$this->assertFalse( LeakedPasswords::flagged( 7 ) );
		$this->assertSame( $user, $this->login( $user, 'a long and unusual phrase' ) );
		$this->assertArrayNotHasKey( LeakedPasswords::LEAKED, $this->meta[7] );
	}

	public function test_a_clean_password_is_checked_again_after_a_month() {
		$user = $this->user( 'later leaked' );
		$this->assertSame( $user, $this->login( $user, 'later leaked' ) );
		$this->assertSame( $user, $this->login( $user, 'later leaked' ) );
		$this->assertCount( 1, $this->requests );
		$print                                      = explode( '|', $this->meta[7][ LeakedPasswords::CLEAN ] )[0];
		$this->meta[7][ LeakedPasswords::CLEAN ]    = $print . '|' . ( time() - 31 * DAY_IN_SECONDS );
		$this->breached[]                           = 'later leaked';
		$this->assertInstanceOf( 'WP_Error', $this->login( $user, 'later leaked' ) );
	}

	public function test_a_known_device_gets_in_and_is_warned() {
		$user                              = $this->user( 'password123' );
		$this->meta[7]['swph_device_salt'] = 'devicesalt';
		$signature                         = hash_hmac( 'sha256', '7|token|devicesalt', 'salt' );
		$_COOKIE[ 'swph_device_' . ( defined( 'COOKIEHASH' ) ? COOKIEHASH : md5( 'https://example.com' ) ) ] = '7|token|' . $signature;
		$this->assertSame( $user, $this->login( $user, 'password123' ) );
		$this->assertTrue( LeakedPasswords::flagged( 7 ) );
	}

	public function test_without_login_protection_people_are_warned_not_refused() {
		// No browser is ever remembered then, so a refusal could never be avoided.
		$this->settings['module_login'] = false;
		$user                           = $this->user( 'password123' );
		$this->assertSame( $user, $this->login( $user, 'password123' ) );
		$this->assertTrue( LeakedPasswords::flagged( 7 ) );
	}

	public function test_a_second_step_replaces_the_refusal() {
		$this->settings['module_twofa']     = true;
		$this->meta[7]['swph_2fa_email_on'] = 1;
		$user                               = $this->user( 'password123' );
		$this->assertSame( $user, $this->login( $user, 'password123' ) );
		$this->assertTrue( LeakedPasswords::flagged( 7 ) );
	}

	public function test_customers_errors_and_application_passwords_are_not_looked_up() {
		$error = new \WP_Error( 'incorrect_password', 'x' );
		$this->assertSame( $error, $this->login( $error, 'password123' ) );

		$user  = $this->user( 'password123' );
		$check = new LeakedPasswords();
		$check->note_app_password( $user );
		$this->assertSame( $user, $check->check_login( $user, 'alice', 'password123' ) );

		$user->allcaps = array( 'read' => true );
		$this->assertSame( $user, $this->login( $user, 'password123' ) );
		$this->assertSame( array(), $this->requests );
	}

	public function test_a_login_through_another_password_store_is_left_alone() {
		$user = $this->user( 'local password' );
		$this->assertSame( $user, $this->login( $user, 'password123' ) );
		$this->assertFalse( LeakedPasswords::flagged( 7 ) );
	}

	public function test_choosing_a_leaked_password_is_refused_everywhere() {
		$check = new LeakedPasswords();
		$user  = $this->user( 'old' );

		$errors = new \WP_Error();
		$check->check_profile( $errors, true, (object) array( 'user_pass' => 'password123' ) );
		$this->assertSame( 'pass', $errors->get_error_code(), 'profile' );

		$errors = new \WP_Error();
		$check->check_reset( $errors, $user );
		$this->assertSame( '', $errors->get_error_code(), 'reset form only shown' );
		$_POST['pass1'] = 'password123';
		$check->check_reset( $errors, new \WP_Error( 'invalid_key', 'x' ) );
		$this->assertSame( '', $errors->get_error_code(), 'bad reset key' );
		$check->check_reset( $errors, $user );
		$this->assertSame( 'pass', $errors->get_error_code(), 'reset' );

		$errors = new \WP_Error();
		$check->check_registration( $errors, 'bob', 'password123' );
		$this->assertSame( 'pass', $errors->get_error_code(), 'WooCommerce register' );

		$errors = new \WP_Error();
		$check->check_checkout( array( 'account_password' => 'password123' ), $errors );
		$this->assertSame( 'pass', $errors->get_error_code(), 'WooCommerce checkout' );

		$errors = new \WP_Error();
		$check->check_profile( $errors, true, (object) array( 'user_pass' => 'a long and unusual phrase' ) );
		$check->check_profile( $errors, true, new \stdClass() );
		$this->assertSame( '', $errors->get_error_code(), 'good or unchanged password' );
	}

	public function test_rest_checks_only_people_who_may_change_the_user() {
		Functions\when( 'get_current_user_id' )->justReturn( 7 );
		$allowed   = true;
		$logged_in = true;
		Functions\when( 'is_user_logged_in' )->alias( function () use ( &$logged_in ) { return $logged_in; } );
		Functions\when( 'current_user_can' )->alias( function () use ( &$allowed ) { return $allowed; } );
		$request = \Mockery::mock();
		$request->shouldReceive( 'get_method' )->andReturn( 'POST' );
		$request->shouldReceive( 'get_route' )->andReturn( '/wp/v2/Users/7' );
		$request->shouldReceive( 'get_param' )->with( 'password' )->andReturn( 'password123' );
		$check = new LeakedPasswords();
		$this->assertSame( 'rest_user_invalid_password', $check->check_rest( null, array(), $request )->get_error_code() );
		$count   = count( $this->requests );
		$allowed = false;
		$this->assertNull( $check->check_rest( null, array(), $request ) );
		$allowed   = true;
		$logged_in = false;
		$this->assertNull( $check->check_rest( null, array(), $request ), 'core lets user 0 edit itself' );
		$this->assertCount( $count, $this->requests );
	}
}
