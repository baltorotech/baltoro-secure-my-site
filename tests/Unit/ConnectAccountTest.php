<?php
namespace SWPH\Tests\Unit;

use SWPH\Connect\Account;
use SWPH\Tests\TestCase;

class ConnectAccountTest extends TestCase {

	use ConnectOptions;

	protected function set_up() {
		parent::set_up();
		$this->stub_options();
	}

	public function test_a_new_site_is_not_connected_and_has_every_field(): void {
		$this->assertFalse( Account::is_connected() );
		$this->assertSame( array_keys( Account::FIELDS ), array_keys( Account::get() ) );
		$this->assertSame( '', Account::channel() );
		$this->assertFalse( Account::verified() );
	}

	public function test_a_well_formed_key_connects(): void {
		$this->connect_account();
		$this->assertTrue( Account::is_connected() );
	}

	public function test_malformed_keys_do_not_connect(): void {
		$bad = array(
			array( 'site_id' => 'short' ),
			array( 'site_id' => 'AbCdEfGhIjKlMnOpQrStU!' ),
			array( 'site_id' => 'AbCdEfGhIjKlMnOpQrStUvW' ),
			array( 'secret' => base64_encode( str_repeat( 'a', 31 ) ) ),
			array( 'secret' => base64_encode( str_repeat( 'a', 33 ) ) ),
			array( 'secret' => 'not base64 at all!' ),
			array( 'state' => 'reconnect' ),
		);
		foreach ( $bad as $change ) {
			$this->connect_account( $change );
			$this->assertFalse( Account::is_connected(), (string) json_encode( $change ) );
		}
	}

	public function test_a_new_email_must_be_checked_again(): void {
		$this->connect_account(
			array(
				'verified'     => true,
				'ses_verified' => true,
				'channel'      => 'ses',
			)
		);
		Account::save( array( 'email' => 'SAM@example.com' ) );
		$this->assertTrue( Account::verified(), 'the same address in other case' );

		Account::save( array( 'email' => 'new@example.com' ) );
		$this->assertFalse( Account::verified() );
		$this->assertFalse( Account::ses_verified() );
		$this->assertSame( '', Account::channel() );
		$this->assertSame( 'new@example.com', Account::email() );
	}

	public function test_unknown_fields_and_channels_are_refused(): void {
		$this->connect_account();
		Account::save( array( 'admin_email' => 'x@example.com' ) );
		$this->assertArrayNotHasKey( 'admin_email', $this->options['swph_connect'] );
		Account::set_channel( 'sms' );
		$this->assertSame( '', Account::channel() );
		Account::set_channel( 'site' );
		$this->assertSame( 'site', Account::channel() );
	}

	public function test_forget_removes_the_account(): void {
		$this->connect_account();
		Account::forget();
		$this->assertArrayNotHasKey( 'swph_connect', $this->options );
		$this->assertFalse( Account::is_connected() );
	}

	public function test_playground_is_never_connected(): void {
		$this->connect_account();
		$software                   = $_SERVER['SERVER_SOFTWARE'] ?? null;
		$_SERVER['SERVER_SOFTWARE'] = 'PHP.wasm';
		\Brain\Monkey\Functions\when( 'sanitize_text_field' )->returnArg();
		\Brain\Monkey\Functions\when( 'wp_unslash' )->returnArg();
		try {
			$this->assertFalse( Account::is_connected() );
		} finally {
			if ( null === $software ) {
				unset( $_SERVER['SERVER_SOFTWARE'] );
			} else {
				$_SERVER['SERVER_SOFTWARE'] = $software;
			}
		}
	}
}

