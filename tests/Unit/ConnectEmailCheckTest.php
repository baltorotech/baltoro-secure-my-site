<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Connect\Account;
use SWPH\Connect\EmailCheck;
use SWPH\Tests\TestCase;

class ConnectEmailCheckTest extends TestCase {

	use ConnectOptions;

	/** @var array<int,array> */
	private $mails = array();

	/** @var array<int,array> */
	private $requests = array();

	/** @var array */
	private $reply = array();

	protected function set_up() {
		parent::set_up();
		$this->stub_options();
		$this->connect_account();
		$this->mails    = array();
		$this->requests = array();
		$this->reply    = array(
			'response' => array( 'code' => 200 ),
			'body'     => '{"ok":true}',
		);
		$mails    = &$this->mails;
		$requests = &$this->requests;
		$reply    = &$this->reply;
		Functions\when( 'wp_salt' )->justReturn( 'test-salt' );
		Functions\when( 'wp_mail' )->alias(
			static function ( $to, $subject, $body, $headers ) use ( &$mails ) {
				$mails[] = compact( 'to', 'subject', 'body', 'headers' );
				return true;
			}
		);
		Functions\when( 'wp_safe_remote_request' )->alias(
			static function ( $url, $args ) use ( &$requests, &$reply ) {
				$requests[] = array(
					'url'  => $url,
					'body' => $args['body'] ?? '',
				);
				return $reply;
			}
		);
		Functions\when( 'wp_remote_retrieve_body' )->alias(
			static function ( $r ) {
				return $r['body'];
			}
		);
		Functions\when( 'wp_remote_retrieve_response_code' )->alias(
			static function ( $r ) {
				return $r['response']['code'];
			}
		);
	}

	private function sent_code(): string {
		$this->assertNotEmpty( $this->mails );
		preg_match( '/\b(\d{6})\b/', end( $this->mails )['body'], $m );
		return $m[1];
	}

	private function wrong( string $code ): string {
		return str_pad( (string) ( ( (int) $code + 1 ) % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	public function test_the_code_is_mailed_in_plain_text_and_only_its_hash_is_kept(): void {
		$this->assertTrue( EmailCheck::start( 7, 'sam@example.com', 1000 ) );
		$mail = $this->mails[0];
		$this->assertSame( 'sam@example.com', $mail['to'] );
		$this->assertSame( 'Your Baltoro Secure My Site code', $mail['subject'] );
		$this->assertContains( 'X-SWPH-Mail: verify', $mail['headers'] );
		$code    = $this->sent_code();
		$pending = Account::get()['code'];
		$this->assertSame( 1000 + 15 * 60, $pending['expires'] );
		$this->assertSame( 0, $pending['tries'] );
		$this->assertStringNotContainsString( $code, (string) json_encode( $this->options ) );
		$this->assertSame( hash_hmac( 'sha256', $code . '|7|sam@example.com|' . $pending['expires'], 'test-salt' ), $pending['hash'] );
	}

	public function test_the_right_code_verifies_through_the_site(): void {
		EmailCheck::start( 7, 'sam@example.com', 1000 );
		$this->assertSame( 'ok', EmailCheck::check( $this->sent_code(), 7, 1060 ) );
		$this->assertTrue( Account::verified() );
		$this->assertSame( 'site', Account::channel() );
		$this->assertFalse( Account::ses_verified() );
		$this->assertSame( array(), Account::get()['code'] );
	}

	public function test_a_code_is_bound_to_the_user_and_expires(): void {
		EmailCheck::start( 7, 'sam@example.com', 1000 );
		$code = $this->sent_code();
		$this->assertSame( 'wrong', EmailCheck::check( $code, 8, 1060 ) );
		$this->assertSame( 'expired', EmailCheck::check( $code, 7, 1000 + 15 * 60 + 1 ) );
		$this->assertFalse( Account::verified() );
	}

	public function test_five_wrong_tries_lock_the_check_until_a_new_code(): void {
		EmailCheck::start( 7, 'sam@example.com', 1000 );
		$code = $this->sent_code();
		for ( $i = 1; $i <= 4; $i++ ) {
			$this->assertSame( 'wrong', EmailCheck::check( $this->wrong( $code ), 7, 1010 ) );
			$this->assertSame( $i, Account::get()['code']['tries'] );
		}
		$this->assertSame( 'locked', EmailCheck::check( $this->wrong( $code ), 7, 1010 ) );
		$this->assertSame( 'locked', EmailCheck::check( $code, 7, 1010 ), 'even the right code is refused once locked' );
		$this->assertFalse( Account::verified() );

		EmailCheck::start( 7, 'sam@example.com', 1100 );
		$this->assertSame( 0, Account::get()['code']['tries'], 'a new code resets the tries' );
		$this->assertSame( 'ok', EmailCheck::check( $this->sent_code(), 7, 1110 ) );
	}

	public function test_the_try_is_counted_before_the_comparison(): void {
		EmailCheck::start( 7, 'sam@example.com', 1000 );
		$saved_tries = array();
		$options     = &$this->options;
		Functions\when( 'update_option' )->alias(
			static function ( $name, $value ) use ( &$options, &$saved_tries ) {
				$options[ $name ] = $value;
				$saved_tries[]    = $value['code']['tries'] ?? null;
				return true;
			}
		);
		EmailCheck::check( $this->sent_code(), 7, 1010 );
		$this->assertSame( 1, $saved_tries[0], 'the first save after a check is the counted try' );
	}

	public function test_changing_the_email_invalidates_the_code(): void {
		EmailCheck::start( 7, 'sam@example.com', 1000 );
		$code = $this->sent_code();
		Account::save( array( 'email' => 'other@example.com' ) );
		$this->assertSame( 'none', EmailCheck::check( $code, 7, 1010 ) );
	}

	public function test_the_fallback_waits_two_minutes_and_confirms_through_baltorotech(): void {
		EmailCheck::start( 7, 'sam@example.com', 1000 );
		$this->assertFalse( EmailCheck::fallback_ready( 1119 ) );
		$this->assertTrue( EmailCheck::fallback_ready( 1120 ) );

		$this->assertSame( 'sent', EmailCheck::send_through_baltorotech( 1120 ) );
		$this->assertSame( 'https://connect.baltorotech.com/v1/verify/send', $this->requests[0]['url'] );
		$this->assertFalse( EmailCheck::fallback_ready( 2000 ) );

		$this->assertSame( 'ok', EmailCheck::check( '123 456', 7, 1130 ) );
		$this->assertSame( 'https://connect.baltorotech.com/v1/verify/confirm', $this->requests[1]['url'] );
		$this->assertSame( '{"code":"123456"}', $this->requests[1]['body'] );
		$this->assertTrue( Account::verified() );
		$this->assertTrue( Account::ses_verified() );
		$this->assertSame( 'ses', Account::channel() );
	}

	public function test_the_mail_service_not_being_ready_is_reported(): void {
		EmailCheck::start( 7, 'sam@example.com', 1000 );
		$this->reply = array(
			'response' => array( 'code' => 503 ),
			'body'     => '{"error":"ses_unavailable"}',
		);
		$this->assertSame( 'unavailable', EmailCheck::send_through_baltorotech( 1200 ) );
		$this->assertTrue( EmailCheck::fallback_ready( 1200 ), 'the offer stays' );
	}
}
