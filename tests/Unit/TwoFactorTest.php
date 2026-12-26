<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Settings;
use SWPH\Tests\TestCase;
use SWPH\TwoFactor\Account;
use SWPH\TwoFactor\BackupCodes;
use SWPH\TwoFactor\EmailCode;
use SWPH\TwoFactor\Manager;
use SWPH\TwoFactor\Profile;
use SWPH\TwoFactor\Totp;
use SWPH\TwoFactor\UsersColumn;

class TwoFactorTest extends TestCase {

	private $meta     = array();
	private $mail     = array();
	private $settings = array();
	private $did      = array();
	private $current  = 1;
	private $transients = array();
	private $site       = array();
	private $cache      = array();
	private $users      = array();

	protected function set_up() {
		parent::set_up();
		foreach ( array( 'MINUTE_IN_SECONDS' => 60, 'HOUR_IN_SECONDS' => 3600, 'DAY_IN_SECONDS' => 86400, 'YEAR_IN_SECONDS' => 31536000 ) as $c => $v ) {
			if ( ! defined( $c ) ) {
				define( $c, $v );
			}
		}
		Settings::flush();
		$this->meta = $this->mail = $this->settings = $this->did = $this->transients = $this->site = $this->cache = $this->users = array();
		$this->current = 1;
		$_POST = array();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'is_super_admin' )->justReturn( false );
		Functions\when( 'get_option' )->alias( function () { return $this->settings; } );
		Functions\when( 'apply_filters' )->alias( function ( $hook, $value ) {
			return 'swph_setting_defaults' === $hook ? Manager::defaults( $value ) : $value;
		} );
		Functions\when( 'get_user_meta' )->alias( function ( $id, $key ) { return $this->meta[ $id ][ $key ] ?? ''; } );
		Functions\when( 'update_user_meta' )->alias( function ( $id, $key, $v ) { $this->meta[ $id ][ $key ] = $v; return true; } );
		Functions\when( 'delete_user_meta' )->alias( function ( $id, $key ) { unset( $this->meta[ $id ][ $key ] ); return true; } );
		// Cheap stand-ins: the real functions are slow on purpose.
		Functions\when( 'wp_hash_password' )->alias( function ( $p ) { return 'h:' . $p; } );
		Functions\when( 'wp_check_password' )->alias( function ( $p, $h ) { return 'h:' . $p === $h; } );
		Functions\when( 'wp_mail' )->alias( function ( $to, $subject, $body ) { $this->mail[] = $body; return true; } );
		Functions\when( 'get_bloginfo' )->justReturn( 'Site' );
		Functions\when( 'wp_specialchars_decode' )->returnArg();
		Functions\when( '__' )->returnArg();
		Functions\when( 'did_action' )->alias( function ( $a ) { return in_array( $a, $this->did, true ) ? 1 : 0; } );
		Functions\when( 'wp_doing_ajax' )->justReturn( false );
		Functions\when( 'get_current_user_id' )->alias( function () { return $this->current; } );
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'wp_verify_nonce' )->justReturn( 1 );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( 'set_transient' )->alias( function ( $k, $v ) { $this->transients[ $k ] = $v; return true; } );
		Functions\when( 'do_action' )->justReturn( null );
		Functions\when( 'get_site_option' )->alias( function ( $k, $d = false ) { return $this->site[ $k ] ?? $d; } );
		Functions\when( 'update_site_option' )->alias( function ( $k, $v ) { $this->site[ $k ] = $v; return true; } );
		Functions\when( 'wp_salt' )->justReturn( 'salt' );
		Functions\when( 'wp_using_ext_object_cache' )->justReturn( true );
		Functions\when( 'wp_cache_add' )->alias( function ( $k, $v ) { if ( isset( $this->cache[ $k ] ) ) { return false; } $this->cache[ $k ] = $v; return true; } );
		Functions\when( 'wp_cache_incr' )->alias( function ( $k, $n ) { $this->cache[ $k ] = ( $this->cache[ $k ] ?? 0 ) + $n; return $this->cache[ $k ]; } );
		Functions\when( 'wp_cache_delete' )->alias( function ( $k ) { unset( $this->cache[ $k ] ); return true; } );
		Functions\when( 'get_userdata' )->alias( function ( $id ) { return $this->users[ $id ] ?? false; } );
		Functions\when( 'sanitize_email' )->returnArg();
	}

	private function user( $id = 1, $roles = array( 'administrator' ) ) {
		$u             = \Mockery::mock( 'WP_User' );
		$u->ID         = $id;
		$u->roles      = $roles;
		$u->user_email = 'alice@example.com';
		$u->user_login = 'alice';
		$u->user_registered = '2020-01-01 00:00:00';
		$this->users[ $id ] = $u;
		return $u;
	}

	private function enrol_totp( $id = 1 ) {
		$secret = Account::pending_secret( $id );
		$this->assertTrue( Account::confirm_totp( $id, Totp::code( $secret, intdiv( time(), 30 ) ) ) );
		return $secret;
	}

	public function test_backup_codes_work_once() {
		$codes = BackupCodes::generate( 1 );
		$this->assertCount( 10, $codes );
		$this->assertMatchesRegularExpression( '/^[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}$/', $codes[0] );
		$this->assertTrue( BackupCodes::consume( 1, strtoupper( str_replace( '-', ' ', $codes[3] ) ) ) );
		$this->assertFalse( BackupCodes::consume( 1, $codes[3] ) );
		$this->assertSame( 9, BackupCodes::remaining( 1 ) );
		$this->assertFalse( BackupCodes::consume( 1, '' ) );
	}

	public function test_email_code_works_once_and_stops_after_five_wrong_tries() {
		$this->assertTrue( EmailCode::send( $this->user() ) );
		preg_match( '/\d{6}/', $this->mail[0], $m );
		$this->assertTrue( EmailCode::verify( 1, $m[0] ) );
		$this->assertFalse( EmailCode::verify( 1, $m[0] ) );

		$this->meta = array();
		EmailCode::send( $this->user() );
		preg_match( '/\d{6}/', $this->mail[1], $m );
		$wrong = '000000' === $m[0] ? '111111' : '000000';
		for ( $i = 0; $i < 5; $i++ ) {
			$this->assertFalse( EmailCode::verify( 1, $wrong ) );
		}
		$this->assertFalse( EmailCode::verify( 1, $m[0] ) );
	}

	public function test_email_code_is_pending_only_while_usable() {
		$this->assertFalse( EmailCode::pending( 7 ) );
		$this->meta[7][ EmailCode::META ] = array( 'hash' => 'h', 'sent' => time(), 'tries' => 0 );
		$this->assertTrue( EmailCode::pending( 7 ) );
		$this->meta[7][ EmailCode::META ]['tries'] = EmailCode::TRIES;
		$this->assertFalse( EmailCode::pending( 7 ), 'used up' );
		$this->meta[7][ EmailCode::META ] = array( 'hash' => 'h', 'sent' => time() - EmailCode::TTL - 1, 'tries' => 0 );
		$this->assertFalse( EmailCode::pending( 7 ), 'expired' );
	}

	public function test_email_code_has_a_cooldown_and_expires() {
		$this->assertTrue( EmailCode::send( $this->user() ) );
		$this->assertFalse( EmailCode::send( $this->user() ) );
		preg_match( '/\d{6}/', $this->mail[0], $m );
		$this->meta[1][ EmailCode::META ]['sent'] = time() - 601;
		$this->assertFalse( EmailCode::verify( 1, $m[0] ) );
	}

	public function test_totp_setup_needs_a_right_code_and_codes_cannot_be_reused() {
		$secret = Account::pending_secret( 1 );
		$this->assertFalse( Account::confirm_totp( 1, '000000' === Totp::code( $secret, intdiv( time(), 30 ) ) ? '111111' : '000000' ) );
		$this->assertNull( Account::totp_secret( 1 ) );
		$this->enrol_totp();
		$this->assertTrue( Account::enrolled( 1 ) );
		// The code used for setup can't be used again to log in.
		$this->assertFalse( Account::verify_totp( 1, Totp::code( $secret, intdiv( time(), 30 ) ) ) );
		$this->assertTrue( Account::verify_totp( 1, Totp::code( $secret, intdiv( time(), 30 ) + 1 ) ) );
	}

	public function test_sealed_secrets_are_tied_to_their_account() {
		require_once dirname( __DIR__, 2 ) . '/mu-plugin/gate/swph-gate.php';
		\SWPH_Gate_Enforcer::$runtime_key = str_repeat( 'k', 64 );
		try {
			$this->meta[1][ Account::TOTP ] = array( 'secret' => 'JBSWY3DPEHPK3PXP', 'last' => 0 );
			Functions\when( 'get_users' )->justReturn( array( 1 ) );
			Account::seal_all();
			$this->assertArrayHasKey( 'sealed', $this->meta[1][ Account::TOTP ] );
			$this->assertSame( 'JBSWY3DPEHPK3PXP', Account::totp_secret( 1 ) );

			// Copied to another account, it opens to nothing.
			$this->meta[2][ Account::TOTP ] = $this->meta[1][ Account::TOTP ];
			$this->assertNull( Account::totp_secret( 2 ) );
			$this->assertTrue( Account::secret_unreadable( 2 ) );

			// A plain secret written straight into the database is refused.
			$this->meta[3][ Account::TOTP ] = array( 'secret' => 'JBSWY3DPEHPK3PXP', 'last' => 0 );
			$this->assertNull( Account::totp_secret( 3 ) );
		} finally {
			\SWPH_Gate_Enforcer::$runtime_key = '';
		}
	}

	public function test_required_role_gets_grace_then_email_codes() {
		$admin = $this->user();
		$this->assertTrue( Account::required( $admin ) );
		$this->assertFalse( Account::needs_challenge( $admin ) );
		$this->site[ Account::SINCE ] = time() - 8 * DAY_IN_SECONDS;
		$this->assertTrue( Account::needs_challenge( $admin ) );
		$this->assertSame( array( 'email' ), Account::methods( $admin ) );

		$editor = $this->user( 2, array( 'editor' ) );
		$this->assertFalse( Account::needs_challenge( $editor ) );

		// A new admin account gets its own grace period from when it was made.
		$new                  = $this->user( 3 );
		$new->user_registered = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		$this->assertFalse( Account::needs_challenge( $new ) );
	}

	public function test_roles_on_other_network_sites_count() {
		Functions\when( 'is_multisite' )->justReturn( true );
		Functions\when( 'plugin_basename' )->justReturn( 'x' );
		Functions\when( 'is_plugin_active_for_network' )->justReturn( false );
		Functions\when( 'maybe_unserialize' )->alias( static function ( $v ) { return is_string( $v ) ? unserialize( $v ) : $v; } );
		$meta = array();
		Functions\when( 'get_user_meta' )->alias( static function ( $id, $key = '' ) use ( &$meta ) { return '' === $key ? $meta : ''; } );
		$had             = $GLOBALS['wpdb'] ?? null;
		$GLOBALS['wpdb'] = (object) array( 'base_prefix' => 'wp_' );
		$visitor         = $this->user( 5, array() );
		$admin           = array( serialize( array( 'administrator' => true ) ) );

		$this->assertFalse( Account::required( $visitor ), 'no role anywhere' );
		$meta = array( 'wp_7_capabilities' => array( serialize( array( 'subscriber' => true ) ) ) );
		$this->assertFalse( Account::required( $visitor ), 'a subscriber elsewhere' );
		$meta['wp_12_capabilities'] = $admin;
		$this->assertTrue( Account::required( $visitor ), 'an administrator of site 12' );
		$meta = array( 'wp_capabilities' => $admin );
		$this->assertTrue( Account::required( $visitor ), 'an administrator of the main site' );
		foreach ( array( 'wp_7_capabilities' => array( serialize( array( 'administrator' => false ) ) ), 'other_7_capabilities' => $admin, 'wp_7_capabilities_old' => $admin, 'wp_8_capabilities' => array( '' ) ) as $key => $value ) {
			$meta = array( $key => $value );
			$this->assertFalse( @Account::required( $visitor ), $key );
		}

		Functions\when( 'is_multisite' )->justReturn( false );
		$meta = array( 'wp_12_capabilities' => $admin );
		$this->assertFalse( Account::required( $visitor ), 'single site' );
		$GLOBALS['wpdb'] = $had;
	}

	public function test_grace_clock_does_not_restart_at_first_login() {
		$this->site[ Account::SINCE ] = time() - 30 * DAY_IN_SECONDS;
		$this->assertSame( 0, Account::grace_left( $this->user() ) );
	}

	public function test_methods_order_and_reset() {
		$this->enrol_totp();
		Account::set_email( 1, true );
		BackupCodes::generate( 1 );
		$this->assertSame( array( 'totp', 'email', 'backup' ), Account::methods( $this->user() ) );
		Account::reset( 1 );
		$this->assertFalse( Account::enrolled( 1 ) );
		$this->assertSame( 0, BackupCodes::remaining( 1 ) );
	}

	public function test_password_step_marks_pending_and_holds_back_cookies() {
		$this->enrol_totp();
		$m    = new Manager();
		$user = $this->user();
		$this->assertSame( $user, $m->authenticate( $user ) );
		$this->assertFalse( $m->send_auth_cookies( true ) );
	}

	public function test_users_without_two_factor_log_in_normally() {
		$m    = new Manager();
		$user = $this->user( 2, array( 'subscriber' ) );
		$this->assertSame( $user, $m->authenticate( $user ) );
		$this->assertTrue( $m->send_auth_cookies( true ) );
		$error = new \WP_Error( 'incorrect_password', 'x' );
		$this->assertSame( $error, $m->authenticate( $error ) );
	}

	public function test_application_passwords_skip_the_second_step() {
		$this->enrol_totp();
		$m    = new Manager();
		$user = $this->user();
		$m->note_app_password( $user );
		$this->assertInstanceOf( 'WP_User', $m->authenticate( $user ) );
		$this->assertTrue( $m->send_auth_cookies( true ) );
	}

	public function test_a_trusted_device_filter_can_skip_the_second_step() {
		$this->enrol_totp();
		$user = $this->user();
		$seen = array();
		$this->skip_filter( function ( $skip, $who ) use ( $user, &$seen ) {
			$seen[] = $skip;
			return false === $skip && $who === $user;
		} );
		$m = new Manager();
		$this->assertSame( $user, $m->authenticate( $user ) );
		$this->assertTrue( $m->send_auth_cookies( true ), 'skipped: cookies go out as normal' );
		$this->assertSame( array( false ), $seen, 'asked once, default false' );
	}

	private function skip_filter( $callback ) {
		Functions\when( 'apply_filters' )->alias( function ( $hook, $value, ...$args ) use ( $callback ) {
			if ( 'swph_2fa_skip' === $hook ) {
				return $callback( $value, ...$args );
			}
			return 'swph_setting_defaults' === $hook ? Manager::defaults( $value ) : $value;
		} );
	}

	public function test_the_skip_filter_needs_a_real_true_and_never_opens_api_logins() {
		$this->enrol_totp();
		$this->skip_filter( function () { return 1; } );
		$m = new Manager();
		$m->authenticate( $this->user() );
		$this->assertFalse( $m->send_auth_cookies( true ), 'a truthy non-true value does not skip' );

		Functions\when( 'wp_doing_ajax' )->justReturn( true );
		$this->assertSame( 'swph_2fa_required', ( new Manager() )->authenticate( $this->user() )->get_error_code() );
	}

	public function test_app_password_for_one_account_does_not_unlock_another() {
		$this->enrol_totp();
		Functions\when( 'wp_doing_ajax' )->justReturn( true );
		$m = new Manager();
		$m->note_app_password( $this->user( 9, array( 'subscriber' ) ) );
		$this->assertSame( 'swph_2fa_required', $m->authenticate( $this->user() )->get_error_code() );

		// Nor does it carry over to the next login in the same multicall.
		$m->note_app_password( $this->user() );
		$m->authenticate( $this->user() );
		$this->assertSame( 'swph_2fa_required', $m->authenticate( $this->user() )->get_error_code() );
	}

	public function test_a_login_page_password_precheck_is_not_refused_but_holds_back_cookies() {
		$this->enrol_totp();
		Functions\when( 'wp_doing_ajax' )->justReturn( true );
		Functions\when( 'sanitize_key' )->returnArg();
		if ( ! class_exists( 'WordfenceLS\\Controller_WordfenceLS', false ) ) {
			eval( 'namespace WordfenceLS; class Controller_WordfenceLS {}' ); // phpcs:ignore Squiz.PHP.Eval.Discouraged -- Stands in for Wordfence being loaded.
		}
		$_POST['action'] = 'wordfence_ls_authenticate';
		try {
			$m    = new Manager();
			$user = $this->user();
			$this->assertSame( $user, $m->authenticate( $user ), 'Wordfence\'s login check gets the user, not our error' );
			$this->assertFalse( $m->send_auth_cookies( true ), 'and no login cookie can go out in that request' );

			// Any other AJAX action is still refused.
			$_POST['action'] = 'some_ajax_login';
			$this->assertSame( 'swph_2fa_required', ( new Manager() )->authenticate( $this->user() )->get_error_code() );
		} finally {
			unset( $_POST['action'] );
		}
	}

	public function test_the_precheck_never_uses_the_skip_filter() {
		$this->enrol_totp();
		Functions\when( 'wp_doing_ajax' )->justReturn( true );
		Functions\when( 'sanitize_key' )->returnArg();
		if ( ! class_exists( 'WordfenceLS\\Controller_WordfenceLS', false ) ) {
			eval( 'namespace WordfenceLS; class Controller_WordfenceLS {}' ); // phpcs:ignore Squiz.PHP.Eval.Discouraged -- Stands in for Wordfence being loaded.
		}
		$asked = 0;
		$this->skip_filter( function () use ( &$asked ) { $asked++; return true; } );
		$_POST['action'] = 'wordfence_ls_authenticate';
		try {
			$m = new Manager();
			$m->authenticate( $this->user() );
			$this->assertSame( 0, $asked, 'a trusted device is not checked (or its token used) before the real login' );
			$this->assertFalse( $m->send_auth_cookies( true ) );
		} finally {
			unset( $_POST['action'] );
		}
	}

	public function test_the_precheck_filter_needs_a_real_true() {
		$this->enrol_totp();
		Functions\when( 'wp_doing_ajax' )->justReturn( true );
		Functions\when( 'sanitize_key' )->returnArg();
		Functions\when( 'apply_filters' )->alias( function ( $hook, $value ) {
			if ( 'swph_2fa_login_precheck' === $hook ) {
				return 1;
			}
			return 'swph_setting_defaults' === $hook ? Manager::defaults( $value ) : $value;
		} );
		$_POST['action'] = 'my_ajax_login';
		try {
			$this->assertSame( 'swph_2fa_required', ( new Manager() )->authenticate( $this->user() )->get_error_code(), 'truthy is not true' );
		} finally {
			unset( $_POST['action'] );
		}
	}

	public function test_password_only_is_refused_where_there_is_no_login_page() {
		$this->enrol_totp();
		Functions\when( 'wp_doing_ajax' )->justReturn( true );
		$result = ( new Manager() )->authenticate( $this->user() );
		$this->assertInstanceOf( \WP_Error::class, $result );
		$this->assertSame( 'swph_2fa_required', $result->get_error_code() );
	}

	public function test_profile_setup_turns_on_app_and_makes_backup_codes() {
		$this->user();
		$secret = Account::pending_secret( 1 );
		$_POST  = array(
			'_swph_2fa_nonce'  => 'n',
			'swph_2fa_confirm' => Totp::code( $secret, intdiv( time(), 30 ) ),
		);
		$errors = new \WP_Error();
		( new Profile() )->save( $errors, true, (object) array( 'ID' => 1 ) );
		$this->assertSame( array(), $errors->get_error_codes() );
		$this->assertNotNull( Account::totp_secret( 1 ) );
		$this->assertCount( 10, $this->transients[ Profile::NEW_CODES . 1 ] );
	}

	public function test_profile_cannot_turn_off_app_without_a_code() {
		$this->user();
		$this->enrol_totp();
		$_POST  = array(
			'_swph_2fa_nonce' => 'n',
			'swph_2fa_off'    => '1',
		);
		$errors = new \WP_Error();
		( new Profile() )->save( $errors, true, (object) array( 'ID' => 1 ) );
		$this->assertSame( array( 'swph_2fa_current' ), $errors->get_error_codes() );
		$this->assertNotNull( Account::totp_secret( 1 ) );
	}

	public function test_profile_turns_off_app_with_a_backup_code() {
		$this->user();
		$this->enrol_totp();
		$codes  = BackupCodes::generate( 1 );
		$_POST  = array(
			'_swph_2fa_nonce'  => 'n',
			'swph_2fa_off'     => '1',
			'swph_2fa_current' => $codes[0],
		);
		$errors = new \WP_Error();
		( new Profile() )->save( $errors, true, (object) array( 'ID' => 1 ) );
		$this->assertSame( array(), $errors->get_error_codes() );
		$this->assertNull( Account::totp_secret( 1 ) );
	}

	public function test_required_admin_keeps_email_on_without_an_app() {
		$this->user();
		Account::set_email( 1, true );
		EmailCode::send( $this->users[1] );
		preg_match( '/\d{6}/', $this->mail[0], $m );
		$_POST  = array(
			'_swph_2fa_nonce'  => 'n',
			'swph_2fa_current' => $m[0],
		);
		$errors = new \WP_Error();
		( new Profile() )->save( $errors, true, (object) array( 'ID' => 1 ) );
		$this->assertSame( array( 'swph_2fa_email' ), $errors->get_error_codes() );
		$this->assertTrue( Account::email_enabled( 1 ) );
	}

	public function test_stolen_session_cannot_add_factors_without_a_code() {
		$this->user();
		Account::set_email( 1, true );
		$secret = Account::pending_secret( 1 );
		$_POST  = array(
			'_swph_2fa_nonce'     => 'n',
			'swph_2fa_email'      => '1',
			'swph_2fa_confirm'    => Totp::code( $secret, intdiv( time(), 30 ) ),
			'swph_2fa_new_backup' => '1',
		);
		$errors = new \WP_Error();
		( new Profile() )->save( $errors, true, (object) array( 'ID' => 1 ) );
		$this->assertSame( array( 'swph_2fa_current' ), $errors->get_error_codes() );
		$this->assertNull( Account::totp_secret( 1 ) );
		$this->assertSame( 0, BackupCodes::remaining( 1 ) );
		$this->assertArrayNotHasKey( Profile::NEW_CODES . 1, $this->transients );
	}

	public function test_email_change_needs_a_code_once_protected() {
		$this->user();
		$this->enrol_totp();
		$_POST = array( 'email' => 'attacker@example.net' );
		$p     = new Profile();
		$p->guard_email_change( 1 );
		$this->assertSame( 'alice@example.com', $_POST['email'] );
		$errors = new \WP_Error();
		$_POST['_swph_2fa_nonce'] = 'n';
		$p->save( $errors, true, (object) array( 'ID' => 1 ) );
		$this->assertSame( array( 'swph_2fa_email_change' ), $errors->get_error_codes() );
	}

	public function test_email_change_through_any_save_path_needs_a_code() {
		$this->user();
		Account::set_email( 1, true );
		$p    = new Profile();
		$data = $p->guard_email_data( array( 'user_email' => 'attacker@example.net' ), true, 1 );
		$this->assertSame( 'alice@example.com', $data['user_email'] );

		// An admin editing someone else is not blocked.
		$this->current = 2;
		$data          = $p->guard_email_data( array( 'user_email' => 'new@example.com' ), true, 1 );
		$this->assertSame( 'new@example.com', $data['user_email'] );
	}

	public function test_proved_email_change_goes_through_after_confirmation() {
		$this->user();
		$secret = $this->enrol_totp();
		$_POST  = array(
			'email'            => 'new@example.com',
			'swph_2fa_current' => Totp::code( $secret, intdiv( time(), 30 ) + 1 ),
		);
		$p = new Profile();
		$p->guard_email_change( 1 );
		$this->assertSame( 'new@example.com', $_POST['email'] );
		// Later, core applies the confirmed change.
		$data = ( new Profile() )->guard_email_data( array( 'user_email' => 'new@example.com' ), true, 1 );
		$this->assertSame( 'new@example.com', $data['user_email'] );
		// The approval works once.
		$data = ( new Profile() )->guard_email_data( array( 'user_email' => 'new@example.com' ), true, 1 );
		$this->assertSame( 'alice@example.com', $data['user_email'] );
	}

	public function test_profile_code_guesses_are_limited() {
		$this->user();
		$secret = $this->enrol_totp();
		$codes  = BackupCodes::generate( 1 );
		for ( $i = 0; $i < Account::MAX_ATTEMPTS; $i++ ) {
			$this->assertFalse( Account::prove( $this->users[1], 'zzzz-zzzz-zzzz' ) );
		}
		$this->assertFalse( Account::prove( $this->users[1], $codes[0] ) );
		$this->assertSame( 10, BackupCodes::remaining( 1 ) );
	}

	public function test_admin_can_reset_another_user() {
		$this->enrol_totp( 5 );
		$_POST  = array(
			'_swph_2fa_nonce' => 'n',
			'swph_2fa_reset'  => '1',
		);
		( new Profile() )->save( new \WP_Error(), true, (object) array( 'ID' => 5 ) );
		$this->assertNull( Account::totp_secret( 5 ) );
	}

	public function test_profile_ignores_posts_without_its_nonce() {
		$this->enrol_totp( 5 );
		Functions\when( 'wp_verify_nonce' )->justReturn( false );
		$_POST = array(
			'_swph_2fa_nonce' => 'bad',
			'swph_2fa_reset'  => '1',
		);
		( new Profile() )->save( new \WP_Error(), true, (object) array( 'ID' => 5 ) );
		$this->assertNotNull( Account::totp_secret( 5 ) );
	}

	public function test_users_list_says_what_protects_each_login() {
		$this->site[ Account::SINCE ] = time();
		$this->assertSame( 'Not set up', UsersColumn::status( $this->user( 5, array( 'subscriber' ) ) ) );
		$this->assertSame( 'Not set up', UsersColumn::status( $this->user( 6 ) ), 'an administrator inside the grace period' );
		$this->site[ Account::SINCE ] = time() - 30 * DAY_IN_SECONDS;
		$this->assertSame( 'Email codes', UsersColumn::status( $this->users[6] ), 'after it, codes go by email' );
		$this->enrol_totp( 5 );
		$this->assertSame( 'Authenticator app', UsersColumn::status( $this->users[5] ) );
		Account::set_email( 5, true );
		$this->assertSame( 'Authenticator app, email codes', UsersColumn::status( $this->users[5] ) );
	}

	public function test_users_column_is_only_for_people_who_manage_the_plugin() {
		Functions\when( 'esc_html' )->returnArg();
		$this->user( 5 );
		$this->enrol_totp( 5 );
		$column = new UsersColumn();
		$this->assertSame( 'Baltoro 2FA', $column->add( array( 'email' => 'Email' ) )['swph_2fa'] );
		$this->assertSame( 'Authenticator app', $column->cell( '', 'swph_2fa', 5 ) );
		$this->assertSame( 'theirs', $column->cell( 'theirs', 'wfls_2fa_status', 5 ), 'other columns are left alone' );
		$this->assertSame( '', $column->cell( '', 'swph_2fa', 99 ) );

		Functions\when( 'current_user_can' )->alias( function ( $cap ) { return 'edit_user' !== $cap; } );
		$this->assertSame( '', $column->cell( '', 'swph_2fa', 5 ), 'a network admin, to a site admin' );

		Functions\when( 'current_user_can' )->justReturn( false );
		$this->assertSame( array( 'email' => 'Email' ), $column->add( array( 'email' => 'Email' ) ) );
		$this->assertSame( '', $column->cell( '', 'swph_2fa', 5 ) );
	}
}
