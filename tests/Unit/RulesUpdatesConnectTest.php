<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Rules\Updates;
use SWPH\Settings;
use SWPH\Tests\TestCase;

class RulesUpdatesConnectTest extends TestCase {

	use ConnectOptions;

	/** @var array<int,array> */
	private $requests = array();

	protected function set_up() {
		parent::set_up();
		$this->stub_options();
		Settings::flush();
		$this->options['swph_settings'] = array( 'rules_updates' => true );
		$this->requests                 = array();
		$requests                       = &$this->requests;
		Functions\when( 'wp_safe_remote_request' )->alias(
			static function ( $url, $args ) use ( &$requests ) {
				$requests[] = array(
					'url'  => $url,
					'args' => $args,
				);
				return array(
					'response' => array( 'code' => 200 ),
					'body'     => 'not a feed',
				);
			}
		);
		Functions\when( 'wp_safe_remote_get' )->alias(
			static function ( $url, $args ) use ( &$requests ) {
				$requests[] = array(
					'url'  => $url,
					'args' => $args,
				);
				return array();
			}
		);
		Functions\when( 'wp_remote_retrieve_body' )->alias(
			static function ( $r ) {
				return $r['body'] ?? '';
			}
		);
		Functions\when( 'wp_remote_retrieve_response_code' )->alias(
			static function ( $r ) {
				return $r['response']['code'] ?? '';
			}
		);
		Functions\when( 'did_action' )->justReturn( 0 );
	}

	protected function tear_down() {
		Settings::flush();
		parent::tear_down();
	}

	private function feed( string $expires_at ): void {
		$this->options[ Updates::FEED ] = array(
			'expires_at' => $expires_at,
			'rules'      => array(
				array(
					'id'   => 'mw-1',
					'kind' => 'malware',
				),
			),
		);
	}

	public function test_nothing_is_fetched_unless_connected(): void {
		$this->assertTrue( Updates::enabled(), 'the switch is on' );
		$this->assertFalse( Updates::active() );
		$this->assertSame( 'not_connected', Updates::pull() );
		Updates::scheduled();
		$this->assertSame( array(), $this->requests );
		$this->assertSame( 0, (int) ( Updates::state()['fails'] ?? 0 ), 'not being connected is not a failure' );
	}

	public function test_a_connected_site_signs_the_request_to_the_rules_host(): void {
		$this->connect_account();
		$this->assertTrue( Updates::active() );
		$result = Updates::pull();
		$this->assertNotSame( 'not_connected', $result );
		$this->assertCount( 1, $this->requests );
		$request = $this->requests[0];
		$this->assertSame( Updates::URL, $request['url'] );
		$this->assertSame( 'GET', $request['args']['method'] );
		$this->assertSame( 0, $request['args']['redirection'] );
		$this->assertMatchesRegularExpression( '/^BaltoroSecureMySite\//', $request['args']['user-agent'] );
		$this->assertSame( 'AbCdEfGhIjKlMnOpQrStUv', $request['args']['headers']['X-Site-Id'] );
		$this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/', $request['args']['headers']['X-Signature'] );
		$this->assertNotSame( 'ok', $result, 'an unsigned file is still refused' );
	}

	public function test_the_switch_does_nothing_while_off(): void {
		$this->connect_account();
		$this->options['swph_settings'] = array( 'rules_updates' => false );
		Settings::flush();
		$this->assertFalse( Updates::active() );
		Updates::scheduled();
		$this->assertSame( array(), $this->requests );
	}

	public function test_a_kept_feed_works_until_it_expires_when_not_connected(): void {
		$this->feed( gmdate( 'c', time() + 3600 ) );
		$this->assertCount( 1, Updates::rules( 'malware' ) );
		$this->assertFalse( Updates::expire() );

		$this->feed( gmdate( 'c', time() - 60 ) );
		$this->assertSame( array(), Updates::rules( 'malware' ) );
		Updates::scheduled();
		$this->assertArrayNotHasKey( Updates::FEED, $this->options, 'the schedule forgets an expired feed' );
		$this->assertSame( array(), $this->requests );
	}

	public function test_a_connected_site_keeps_its_feed_while_pulls_fail(): void {
		$this->connect_account();
		$this->feed( gmdate( 'c', time() - 60 ) );
		$this->assertCount( 1, Updates::rules( 'malware' ) );
	}
}
