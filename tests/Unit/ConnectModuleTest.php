<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Connect\Account;
use SWPH\Connect\Connect;
use SWPH\Tests\TestCase;

class ConnectModuleTest extends TestCase {

	use ConnectOptions;

	/** @var array<int,array> */
	private $requests = array();

	protected function set_up() {
		parent::set_up();
		$this->stub_options();
		$this->requests = array();
		$requests       = &$this->requests;
		Functions\when( 'wp_safe_remote_request' )->alias(
			static function ( $url, $args ) use ( &$requests ) {
				$requests[] = array(
					'url'  => $url,
					'args' => $args,
				);
				return array(
					'response' => array( 'code' => 200 ),
					'body'     => '{"ok":true}',
				);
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
		Functions\when( 'wp_clear_scheduled_hook' )->justReturn( 0 );
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'home_url' )->justReturn( 'https://shop.example.com/' );
		Functions\when( 'esc_url_raw' )->returnArg();
		Functions\when( 'wp_strip_all_tags' )->alias( 'strip_tags' );
		Functions\when( 'get_bloginfo' )->justReturn( '6.7' );
		Functions\when( 'get_locale' )->justReturn( 'en_US' );
		Functions\when( 'get_plugins' )->justReturn( array() );
		Functions\when( 'wp_get_themes' )->justReturn( array() );
	}

	private function beat_body(): array {
		Connect::send_beat( array() );
		$last = end( $this->requests );
		$this->assertSame( 'https://connect.baltorotech.com/v1/heartbeat', $last['url'] );
		return json_decode( $last['args']['body'], true );
	}

	public function test_events_are_sent_only_when_connected_and_never_wait(): void {
		Connect::event( 'deactivated' );
		$this->assertSame( array(), $this->requests );

		$this->connect_account();
		Connect::event( 'deactivated' );
		Connect::event( 'something_else' );
		$this->assertCount( 1, $this->requests );
		$this->assertSame( 'https://connect.baltorotech.com/v1/event', $this->requests[0]['url'] );
		$this->assertFalse( $this->requests[0]['args']['blocking'] );
		$this->assertSame( 3, $this->requests[0]['args']['timeout'] );
		$this->assertSame( '{"event":"deactivated"}', $this->requests[0]['args']['body'] );
	}

	public function test_deactivation_then_activation_says_reactivated_once(): void {
		$this->connect_account();
		Connect::deactivated();
		$this->assertTrue( Account::get()['deactivated'] );
		Connect::activated();
		Connect::activated();
		$events = array_map(
			static function ( $r ) {
				return json_decode( $r['args']['body'], true )['event'];
			},
			$this->requests
		);
		$this->assertSame( array( 'deactivated', 'reactivated' ), $events );
	}

	public function test_the_heartbeat_sends_name_and_email_only_when_they_change(): void {
		$this->connect_account(
			array(
				'sent_name'  => 'Sam Owner',
				'sent_email' => 'sam@example.com',
				'consent'    => Connect::CONSENT,
			)
		);
		Functions\when( 'is_multisite' )->justReturn( false );
		$body = $this->beat_body_with_checks();
		$this->assertArrayNotHasKey( 'name', $body );
		$this->assertArrayNotHasKey( 'email', $body );
		$this->assertSame( Connect::CONSENT, $body['consent'] );

		Account::save( array( 'email' => 'new@example.com' ) );
		$body = $this->beat_body_with_checks();
		$this->assertSame( 'new@example.com', $body['email'] );
		$this->assertArrayNotHasKey( 'name', $body );
		$this->assertSame( 'new@example.com', Account::get()['sent_email'] );
		$this->assertArrayNotHasKey( 'email', $this->beat_body_with_checks() );
	}

	public function test_the_card_shows_a_week_after_skip_until_dismissed(): void {
		$now                                 = 1000000;
		$this->options[ Connect::ASKED ]     = array(
			'at'  => $now - 6 * 86400,
			'how' => 'skip',
		);
		$this->assertFalse( Connect::card_due( $now ) );
		$this->assertTrue( Connect::card_due( $now + 86400 ) );
		$this->options[ Connect::ASKED ]['card'] = 'dismissed';
		$this->assertFalse( Connect::card_due( $now + 86400 ) );

		$this->options[ Connect::ASKED ] = array(
			'at'  => $now - 30 * 86400,
			'how' => 'allow',
		);
		$this->assertFalse( Connect::card_due( $now ) );
	}

	public function test_the_opt_in_is_offered_until_answered(): void {
		$this->assertTrue( Connect::should_offer() );
		$this->options[ Connect::ASKED ] = array(
			'at'  => 1,
			'how' => 'skip',
		);
		$this->assertFalse( Connect::should_offer() );
		unset( $this->options[ Connect::ASKED ] );
		$this->connect_account();
		$this->assertFalse( Connect::should_offer() );
	}

	private function beat_body_with_checks(): array {
		return $this->beat_body();
	}
}
