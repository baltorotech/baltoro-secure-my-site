<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Connect\Account;
use SWPH\Connect\Client;
use SWPH\Tests\TestCase;

class ConnectClientTest extends TestCase {

	use ConnectOptions;

	/** @var array<int,array{url:string,args:array}> */
	private $sent = array();

	/** @var mixed */
	private $reply;

	protected function set_up() {
		parent::set_up();
		$this->stub_options();
		$this->sent  = array();
		$this->reply = array(
			'response' => array( 'code' => 200 ),
			'body'     => '{"ok":true}',
		);
		$sent  = &$this->sent;
		$reply = &$this->reply;
		Functions\when( 'wp_safe_remote_request' )->alias(
			static function ( $url, $args ) use ( &$sent, &$reply ) {
				$sent[] = array(
					'url'  => $url,
					'args' => $args,
				);
				return $reply;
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
	}

	public function test_the_signature_matches_the_shared_test_vector(): void {
		$this->assertSame(
			'b3e671a96fec524889037a07c4210e31a8ddedf2476389fe30835927006d5384',
			Client::sign( 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=', 'AbCdEfGhIjKlMnOpQrStUv', 'POST', 'connect.baltorotech.com', '/v1/heartbeat', '1766016000', '{"ok":true}' )
		);
		$this->assertSame(
			'e20aab83fca97c58a6d69581cfcd5a571d2003a5fd01495deb2dcc6d8f615e44',
			Client::sign( 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=', 'AbCdEfGhIjKlMnOpQrStUv', 'GET', 'rules.baltorotech.com', '/free/v1/rules.json', '1766016000', '' )
		);
	}

	public function test_nothing_is_sent_unless_connected(): void {
		$result = Client::request( 'POST', '/v1/heartbeat', array( 'a' => 1 ) );
		$this->assertSame( 0, $result['status'] );
		$this->assertSame( array(), $this->sent );
	}

	public function test_a_signed_request_has_our_headers_and_a_valid_signature(): void {
		$this->connect_account();
		$result = Client::request( 'POST', '/v1/heartbeat', array( 'score' => 80 ) );
		$this->assertSame( 200, $result['status'] );
		$this->assertSame( array( 'ok' => true ), $result['body'] );
		$this->assertCount( 1, $this->sent );

		$args = $this->sent[0]['args'];
		$this->assertSame( 'https://connect.baltorotech.com/v1/heartbeat', $this->sent[0]['url'] );
		$this->assertSame( 'BaltoroSecureMySite/' . SWPH_VERSION, $args['user-agent'] );
		$this->assertSame( 0, $args['redirection'] );
		$this->assertTrue( $args['sslverify'] );
		$this->assertSame( '{"score":80}', $args['body'] );
		$headers = $args['headers'];
		$this->assertSame( 'AbCdEfGhIjKlMnOpQrStUv', $headers['X-Site-Id'] );
		$this->assertSame( 'application/json', $headers['Content-Type'] );
		$expected = Client::sign( 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=', 'AbCdEfGhIjKlMnOpQrStUv', 'POST', 'connect.baltorotech.com', '/v1/heartbeat', $headers['X-Timestamp'], '{"score":80}' );
		$this->assertSame( $expected, $headers['X-Signature'] );
		$this->assertStringNotContainsString( 'AAECAwQF', (string) json_encode( $args ), 'the secret itself is never sent' );
	}

	public function test_only_our_two_hosts_may_be_used(): void {
		$this->connect_account();
		Client::request( 'GET', '/free/v1/rules.json', null, 10, true, 'https://rules.baltorotech.com' );
		$this->assertSame( 'https://rules.baltorotech.com/free/v1/rules.json', $this->sent[0]['url'] );
		$this->assertArrayNotHasKey( 'body', $this->sent[0]['args'] );

		foreach ( array( 'https://evil.example.com', 'http://connect.baltorotech.com', 'https://connect.baltorotech.com.evil.test' ) as $base ) {
			$this->assertSame( 0, Client::request( 'GET', '/v1/x', null, 10, true, $base )['status'], $base );
		}
		$this->assertSame( 0, Client::request( 'GET', '@evil.example.com/' )['status'] );
		$this->assertCount( 1, $this->sent );
	}

	public function test_a_refused_key_asks_for_a_reconnect_and_stops_requests(): void {
		$this->connect_account();
		$this->reply = array(
			'response' => array( 'code' => 401 ),
			'body'     => '{"error":"signature"}',
		);
		Client::request( 'POST', '/v1/heartbeat', array() );
		$this->assertSame( 'reconnect', Account::get()['state'] );
		$this->assertSame( 'AbCdEfGhIjKlMnOpQrStUv', Account::get()['site_id'], 'nothing is deleted' );
		Client::request( 'POST', '/v1/heartbeat', array() );
		$this->assertCount( 1, $this->sent );
	}

	public function test_a_clock_error_does_not_ask_for_a_reconnect(): void {
		$this->connect_account();
		$this->reply = array(
			'response' => array( 'code' => 401 ),
			'body'     => '{"error":"clock","now":1}',
		);
		Client::request( 'POST', '/v1/heartbeat', array() );
		$this->assertSame( '', Account::get()['state'] );
	}

	public function test_a_replay_error_does_not_ask_for_a_reconnect(): void {
		$this->connect_account();
		$this->reply = array(
			'response' => array( 'code' => 401 ),
			'body'     => '{"error":"replay"}',
		);
		Client::request( 'POST', '/v1/heartbeat', array() );
		$this->assertSame( '', Account::get()['state'] );
	}

	public function test_network_errors_return_status_zero(): void {
		$this->connect_account();
		$this->reply = new \WP_Error( 'http_request_failed', 'down' );
		$this->assertSame( 0, Client::request( 'POST', '/v1/heartbeat' )['status'] );
	}

	public function test_only_a_well_formed_connect_reply_is_accepted(): void {
		$good = array(
			'site_id' => 'AbCdEfGhIjKlMnOpQrStUv',
			'secret'  => base64_encode( random_bytes( 32 ) ),
		);
		$this->assertSame( $good, Client::key_from( $good ) );
		$bad = array(
			array(),
			array( 'site_id' => $good['site_id'] ),
			array( 'secret' => $good['secret'] ),
			array_merge( $good, array( 'site_id' => 'AbCdEfGhIjKlMnOpQrStU' ) ),
			array_merge( $good, array( 'site_id' => 'AbCdEfGhIjKlMnOpQrSt-v' ) ),
			array_merge( $good, array( 'secret' => base64_encode( random_bytes( 16 ) ) ) ),
			array_merge( $good, array( 'secret' => '!!!!' ) ),
			array_merge( $good, array( 'site_id' => array( 'x' ) ) ),
		);
		foreach ( $bad as $body ) {
			$this->assertNull( Client::key_from( $body ), (string) json_encode( $body ) );
		}
	}

	public function test_connect_is_unsigned_and_stores_nothing_itself(): void {
		$this->reply = array(
			'response' => array( 'code' => 200 ),
			'body'     => '{"site_id":"bad","secret":"x"}',
		);
		$this->assertNull( Client::connect( array( 'email' => 'sam@example.com' ) ) );
		$this->assertSame( 'https://connect.baltorotech.com/v1/connect', $this->sent[0]['url'] );
		$this->assertArrayNotHasKey( 'X-Signature', $this->sent[0]['args']['headers'] );
		$this->assertArrayNotHasKey( 'swph_connect', $this->options );
	}
}
