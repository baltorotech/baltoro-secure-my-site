<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Admin\CaptchaSettings;
use SWPH\Login\Captcha;
use SWPH\Login\LeakedPasswords;
use SWPH\Login\Protection;
use SWPH\Login\Turnstile;
use SWPH\Plugin;
use SWPH\Settings;
use SWPH\Tests\TestCase;

class CaptchaTest extends TestCase {

	const SECRET = 'a-real-looking-secret-key-000';

	private $settings   = array();
	private $transients = array();
	private $users      = array();
	private $reply      = array();
	private $sent       = array();
	private $status     = 200;
	private $on_login   = 1;
	private $network    = false;
	private $blog       = 1;

	protected function set_up() {
		parent::set_up();
		foreach ( array( 'WEEK_IN_SECONDS' => 604800, 'YEAR_IN_SECONDS' => 31536000 ) as $c => $v ) {
			if ( ! defined( $c ) ) {
				define( $c, $v );
			}
		}
		Settings::flush();
		$_POST                  = array();
		$_COOKIE                = array();
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		$this->settings         = array(
			'captcha_on'       => true,
			'captcha_site_key' => '0x4AAAAAAAsitekey',
			'captcha_secret'   => self::SECRET,
		);
		$this->good( 'swph-login' );
		Functions\when( 'is_multisite' )->alias( function () { return $this->network; } );
		Functions\when( 'is_plugin_active_for_network' )->justReturn( false );
		Functions\when( 'plugin_basename' )->returnArg();
		Functions\when( 'get_current_blog_id' )->alias( function () { return $this->blog; } );
		// Most tests start with the server's own check done.
		$this->transients = array( Captcha::SERVICE => Turnstile::OK );
		Functions\when( 'get_option' )->alias( function () { return $this->settings; } );
		Functions\when( 'update_option' )->alias( function ( $k, $v ) { $this->settings = $v; return true; } );
		Functions\when( 'apply_filters' )->alias( function ( $hook, $value ) {
			return 'swph_setting_defaults' === $hook ? Captcha::defaults( Protection::defaults( $value ) ) : $value;
		} );
		Functions\when( 'did_action' )->alias( function () { return $this->on_login; } );
		Functions\when( 'get_site_transient' )->alias( function ( $k ) { return $this->transients[ $k ] ?? false; } );
		Functions\when( 'set_site_transient' )->alias( function ( $k, $v ) { $this->transients[ $k ] = $v; return true; } );
		Functions\when( 'delete_site_transient' )->alias( function ( $k ) { unset( $this->transients[ $k ] ); return true; } );
		Functions\when( 'wp_parse_url' )->alias( 'parse_url' );
		Functions\when( 'home_url' )->justReturn( 'https://www.example.com' );
		Functions\when( 'site_url' )->justReturn( 'https://www.example.com/wp' );
		Functions\when( 'network_home_url' )->justReturn( 'https://www.example.com' );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( '__' )->returnArg();
		Functions\when( 'sanitize_user' )->returnArg();
		Functions\when( 'is_email' )->justReturn( false );
		Functions\when( 'get_user_by' )->alias( function ( $f, $v ) { return $this->users[ $v ] ?? false; } );
		Functions\when( 'get_user_meta' )->justReturn( 'devicesalt' );
		Functions\when( 'wp_salt' )->justReturn( 'salt' );
		Functions\when( 'wp_remote_retrieve_response_code' )->alias( function ( $r ) { return $r['code']; } );
		Functions\when( 'wp_remote_retrieve_body' )->alias( function ( $r ) { return $r['body']; } );
		Functions\when( 'wp_remote_post' )->alias( function ( $url, $args ) {
			$this->sent[] = array( $url, $args );
			return $this->reply instanceof \WP_Error ? $this->reply : array( 'code' => $this->status, 'body' => is_string( $this->reply ) ? $this->reply : json_encode( $this->reply ) );
		} );
	}

	private function good( $action, $host = 'example.com' ) {
		$this->reply = array( 'success' => true, 'action' => $action, 'hostname' => $host );
	}

	private function check( $token = 'tok.en', $hosts = array( 'www.example.com' ) ) {
		return Turnstile::check( $token, self::SECRET, 'swph-login', $hosts );
	}

	private function user( $id = 7, $login = 'alice' ) {
		$u     = \Mockery::mock( 'WP_User' );
		$u->ID = $id;
		return $this->users[ $login ] = $u;
	}

	public function test_a_good_answer_passes_and_only_the_key_and_answer_are_sent() {
		$this->assertSame( Turnstile::OK, $this->check() );
		$this->assertSame( array( 'secret' => self::SECRET, 'response' => 'tok.en' ), $this->sent[0][1]['body'] );
		$this->assertStringNotContainsString( 'example.com', $this->sent[0][1]['user-agent'] );
	}

	public function test_missing_and_malformed_answers_never_reach_cloudflare() {
		$this->assertSame( Turnstile::MISSING, $this->check( '' ) );
		$this->assertSame( Turnstile::BAD, $this->check( str_repeat( 'a', 2049 ) ) );
		$this->assertSame( Turnstile::BAD, $this->check( "a\n" ) );
		$this->assertSame( Turnstile::BAD, $this->check( 'a b' ) );
		$this->assertSame( array(), $this->sent );
	}

	public function test_an_answer_for_another_form_or_site_is_refused() {
		$this->good( 'swph-comments' );
		$this->assertSame( Turnstile::BAD, $this->check() );
		$this->reply = array( 'success' => true, 'hostname' => 'example.com' );
		$this->assertSame( Turnstile::BAD, $this->check() );
		$this->good( 'swph-login', 'evil.example' );
		$this->assertSame( Turnstile::HOST, $this->check() );
		$this->reply = array( 'success' => true, 'action' => 'swph-login' );
		$this->assertSame( Turnstile::HOST, $this->check( 'tok', array( '' ) ) );
	}

	public function test_only_an_outage_or_a_dead_key_counts_as_one() {
		$this->reply = new \WP_Error( 'http', 'x' );
		$this->assertSame( Turnstile::DOWN, $this->check() );
		$this->reply  = 'oops';
		$this->status = 503;
		$this->assertSame( Turnstile::DOWN, $this->check() );
		// Things a visitor might be able to cause stay closed.
		$this->status = 429;
		$this->assertSame( Turnstile::ODD, $this->check() );
		$this->status = 200;
		foreach ( array( 'internal-error', 'bad-request', 'timeout-or-duplicate', 'invalid-input-response' ) as $code ) {
			$this->reply = array( 'success' => false, 'error-codes' => array( $code ) );
			$this->assertSame( Turnstile::BAD, $this->check(), $code );
		}
		$this->reply = array( 'success' => 'true', 'action' => 'swph-login', 'hostname' => 'example.com' );
		$this->assertSame( Turnstile::BAD, $this->check(), 'only a real true passes' );
		$this->reply = array( 'success' => false, 'error-codes' => array( 'invalid-input-secret' ) );
		$this->assertSame( Turnstile::SECRET, $this->check() );
	}

	public function test_login_without_an_answer_gets_the_same_error_for_right_and_wrong_passwords() {
		$user  = $this->user();
		$right = ( new Captcha() )->check_login( $user, 'alice', 'right' );
		$wrong = ( new Captcha() )->check_login( new \WP_Error( 'swph_invalid_login', 'no' ), 'alice', 'wrong' );
		$this->assertSame( Captcha::MISSING, $right->get_error_code() );
		$this->assertEquals( $right, $wrong );
	}

	public function test_login_with_an_answer_keeps_the_result() {
		$_POST[ Turnstile::FIELD ] = 'tok.en';
		$user                      = $this->user();
		$wrong                     = new \WP_Error( 'swph_invalid_login', 'no' );
		$captcha                   = new Captcha();
		$this->assertSame( $user, $captcha->check_login( $user, 'alice', 'right' ) );
		$this->assertSame( $wrong, $captcha->check_login( $wrong, 'alice', 'wrong' ) );
		$this->assertCount( 1, $this->sent, 'an answer works once, so it is asked about once per request' );
	}

	public function test_lockouts_other_login_paths_and_cookie_logins_are_left_alone() {
		$locked = new \WP_Error( 'swph_locked_out', 'x' );
		$this->assertSame( $locked, ( new Captcha() )->check_login( $locked, 'alice', 'x' ) );
		$user = $this->user();
		$this->assertSame( $user, ( new Captcha() )->check_login( $user, '', '' ) );
		$this->on_login = 0;
		$this->assertSame( $user, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
		$this->assertSame( array(), $this->sent );
	}

	/**
	 * The leaked password check asks an outside service, which takes time. If it
	 * ran for a login the CAPTCHA refuses, that time would show the password was right.
	 */
	public function test_a_login_the_captcha_refuses_never_reaches_the_leaked_password_check() {
		$modules = ( new \ReflectionProperty( Plugin::class, 'modules' ) );
		if ( PHP_VERSION_ID < 80100 ) {
			$modules->setAccessible( true );
		}
		$order = array_values( array_intersect( $modules->getValue(), array( Protection::class, Captcha::class, LeakedPasswords::class ) ) );
		$this->assertSame( array( Protection::class, Captcha::class, LeakedPasswords::class ), $order, 'all three run at priority 99, in this order' );

		$this->settings += array( 'leaked_passwords' => true, 'module_twofa' => false );
		$asked           = array();
		Functions\when( 'wp_check_password' )->justReturn( true );
		Functions\when( 'update_user_meta' )->justReturn( true );
		Functions\when( 'delete_user_meta' )->justReturn( true );
		Functions\when( 'wp_remote_get' )->alias( function ( $url ) use ( &$asked ) {
			$asked[] = $url;
			return array( 'code' => 200, 'body' => str_repeat( 'F', 35 ) . ':1' );
		} );
		$user            = $this->user();
		$user->user_pass = 'hash';
		$user->roles     = array( 'editor' );
		$user->allcaps   = array( 'edit_posts' => true );
		Functions\when( 'get_userdata' )->justReturn( $user );
		$login           = static function () use ( $user ) {
			return ( new LeakedPasswords() )->check_login( ( new Captcha() )->check_login( $user, 'alice', 'right' ), 'alice', 'right' );
		};

		$this->assertSame( Captcha::MISSING, $login()->get_error_code() );
		$_POST[ Turnstile::FIELD ] = 'tok.en';
		$this->reply               = array( 'success' => false, 'error-codes' => array( 'invalid-input-response' ) );
		$this->assertSame( Captcha::REFUSED, $login()->get_error_code() );
		$this->assertSame( array(), $asked );

		$this->good( 'swph-login' );
		$this->assertSame( $user, $login() );
		$this->assertCount( 1, $asked, 'a login that passes is still checked' );
	}

	public function test_a_known_browser_and_an_allowed_address_need_no_answer() {
		$user     = $this->user();
		$name     = 'swph_device_' . ( defined( 'COOKIEHASH' ) ? COOKIEHASH : md5( 'https://www.example.com' ) );
		$sign     = static function ( $id ) { return $id . '|t|' . hash_hmac( 'sha256', $id . '|t|devicesalt', 'salt' ); };
		$_COOKIE[ $name ] = $sign( 7 );
		$this->assertSame( $user, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
		// Another account's cookie doesn't count.
		$_COOKIE[ $name ] = $sign( 8 );
		$this->assertInstanceOf( \WP_Error::class, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
		$_COOKIE                          = array();
		$this->settings['login_allowlist'] = array( '203.0.113.0/24' );
		Settings::flush();
		$this->assertSame( $user, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
	}

	public function test_an_outage_lets_people_in_and_is_noted_once_until_a_check_works() {
		$_POST[ Turnstile::FIELD ] = 'tok.en';
		$user                      = $this->user();
		$this->reply               = new \WP_Error( 'http', 'x' );
		$this->assertSame( $user, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
		$this->assertSame( Turnstile::DOWN, $this->transients[ Captcha::PROBLEM ] );
		$this->good( 'swph-login' );
		$this->assertSame( $user, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
		$this->assertArrayNotHasKey( Captcha::PROBLEM, $this->transients );
	}

	public function test_turning_on_needs_a_passed_test_and_new_keys_turn_it_off() {
		$this->assertArrayHasKey( 'success', CaptchaSettings::save_keys( '0x4AAAAAAAsitekey', '' ) );
		$this->assertTrue( Settings::get( 'captcha_on' ), 'saving the same keys changes nothing' );
		$this->assertArrayHasKey( 'error', CaptchaSettings::save_keys( '0x4AAAAAAAotherkey', '' ), 'a new site key needs its secret' );
		$this->assertArrayHasKey( 'error', CaptchaSettings::save_keys( '1x00000000000000000000AA', self::SECRET ) );
		$this->assertTrue( Settings::get( 'captcha_on' ) );
		$this->assertArrayHasKey( 'success', CaptchaSettings::save_keys( '0x4AAAAAAAotherkey', self::SECRET . '1' ) );
		$this->assertFalse( Settings::get( 'captcha_on' ) );

		foreach ( array( new \WP_Error( 'http', 'x' ), array( 'success' => false, 'error-codes' => array( 'invalid-input-secret' ) ), array( 'success' => true, 'action' => 'swph-login', 'hostname' => 'example.com' ) ) as $reply ) {
			$this->reply = $reply;
			$this->assertArrayHasKey( 'error', CaptchaSettings::turn_on( 'tok.en' ) );
			$this->assertFalse( Settings::get( 'captcha_on' ) );
		}
	}

	public function test_refused_answers_count_for_the_address_but_never_for_the_account() {
		$this->user();
		$counted = array();
		Functions\when( 'wp_using_ext_object_cache' )->justReturn( true );
		Functions\when( 'wp_cache_add' )->justReturn( true );
		Functions\when( 'wp_cache_incr' )->alias( function ( $k, $n ) use ( &$counted ) { $counted[] = array( $k, $n ); return 1; } );
		Functions\when( 'wp_cache_get' )->justReturn( 1 );
		$p = new Protection();
		$p->record_failure( 'alice', new \WP_Error( Captcha::MISSING, 'x' ) );
		$this->assertSame( array(), $counted );
		$p->record_failure( 'alice', new \WP_Error( Captcha::REFUSED, 'x' ) );
		$refused = count( $counted );
		$counted = array();
		$p->record_failure( 'alice', new \WP_Error( 'incorrect_password', 'x' ) );
		$this->assertLessThan( count( $counted ), $refused );
	}

	private function signon( Captcha $c, $username, &$password ) {
		$c->before_password( $username, $password );
	}

	public function test_the_password_is_dropped_before_anything_reads_it() {
		$user    = $this->user();
		$captcha = new Captcha();
		$pass    = 'right';
		$this->signon( $captcha, 'alice', $pass );
		$this->assertSame( '', $pass );
		$error = $captcha->check_login( new \WP_Error( 'empty_password', 'x' ), 'alice', '' );
		$this->assertSame( Captcha::MISSING, $error->get_error_code() );

		$_POST[ Turnstile::FIELD ] = 'bad one';
		$captcha                   = new Captcha();
		$pass                      = 'right';
		$this->signon( $captcha, 'alice', $pass );
		$this->assertSame( '', $pass );
		$this->assertSame( Captcha::REFUSED, $captcha->check_login( new \WP_Error( 'empty_password', 'x' ), 'alice', '' )->get_error_code() );

		$_POST[ Turnstile::FIELD ] = 'tok.en';
		$captcha                   = new Captcha();
		$this->sent                = array();
		$pass                      = 'right';
		$this->signon( $captcha, 'alice', $pass );
		$this->assertSame( 'right', $pass );
		$this->assertSame( $user, $captcha->check_login( $user, 'alice', 'right' ) );
		$this->assertCount( 1, $this->sent );
	}

	public function test_a_junk_answer_that_times_out_opens_nothing_for_others() {
		$user                      = $this->user();
		$_POST[ Turnstile::FIELD ] = 'junk';
		$this->reply               = new \WP_Error( 'http', 'timeout' );
		( new Captcha() )->check_login( $user, 'alice', 'x' );
		$this->assertSame( Turnstile::OK, $this->transients[ Captcha::SERVICE ] );
		$_POST = array();
		$this->assertInstanceOf( \WP_Error::class, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
	}

	public function test_one_sites_dead_key_does_not_open_another_sites_forms() {
		$this->network    = true;
		$this->transients = array();
		$user             = $this->user();
		$this->reply      = array( 'success' => false, 'error-codes' => array( 'invalid-input-secret' ) );
		$this->assertSame( $user, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
		$this->blog  = 2;
		$this->reply = array( 'success' => false, 'error-codes' => array( 'invalid-input-response' ) );
		$this->assertInstanceOf( \WP_Error::class, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
		$this->assertArrayNotHasKey( Captcha::PROBLEM . '_2', $this->transients );
	}

	public function test_an_outage_lets_people_in_without_an_answer_and_is_asked_about_once_a_minute() {
		$this->transients = array();
		$user        = $this->user();
		$this->reply = new \WP_Error( 'http', 'x' );
		for ( $i = 0; $i < 3; $i++ ) {
			$this->assertSame( $user, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
		}
		$this->assertCount( 1, $this->sent );
		$this->assertSame( Turnstile::DOWN, $this->transients[ Captcha::PROBLEM ] );

		// Cloudflare answers, so a missing answer is the visitor's.
		$this->transients = array();
		$this->sent       = array();
		$this->reply      = array( 'success' => false, 'error-codes' => array( 'invalid-input-response' ) );
		for ( $i = 0; $i < 3; $i++ ) {
			$this->assertInstanceOf( \WP_Error::class, ( new Captcha() )->check_login( $user, 'alice', 'x' ) );
		}
		$this->assertCount( 1, $this->sent );
	}

	public function test_faults_on_our_side_are_refused_but_not_counted() {
		$user                      = $this->user();
		$_POST[ Turnstile::FIELD ] = 'tok.en';
		$this->good( 'swph-login', 'other.example' );
		$this->assertSame( Captcha::UNCHECKED, ( new Captcha() )->check_login( $user, 'alice', 'x' )->get_error_code() );
		$this->reply  = '<html>';
		$this->status = 403;
		$this->assertSame( Captcha::UNCHECKED, ( new Captcha() )->check_login( $user, 'alice', 'x' )->get_error_code() );
		$counted = 0;
		Functions\when( 'wp_using_ext_object_cache' )->alias( function () use ( &$counted ) { ++$counted; return true; } );
		( new Protection() )->record_failure( 'alice', new \WP_Error( Captcha::UNCHECKED, 'x' ) );
		$this->assertSame( 0, $counted );
	}

	public function test_taking_it_off_a_form_raises_the_alert() {
		$on  = array( 'captcha_on' => true, 'captcha_forms' => array( 'login', 'register' ) );
		$off = array( 'captcha_on' => true, 'captcha_forms' => array( 'register', 'comments' ) );
		$this->assertSame( array( 'captcha_on' ), \SWPH\Alerts\Events::switched_off( $on, $off, array() ) );
		$this->assertSame( array(), \SWPH\Alerts\Events::switched_off( array( 'captcha_on' => false ) + $on, $off, array() ) );
		$this->assertSame( array( 'captcha_on' ), \SWPH\Alerts\Events::switched_off( $on, array( 'captcha_on' => false ) + $off, array() ) );
	}
}
