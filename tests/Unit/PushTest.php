<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Push\Crypto;
use SWPH\Push\Sender;
use SWPH\Push\Subscriptions;
use SWPH\Push\Vapid;
use SWPH\Settings;
use SWPH\Tests\TestCase;

class PushTest extends TestCase {

	const P256DH = 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4';
	const AUTH   = 'BTBZMqHH6r4Tts7J_aSIgg';

	private $options    = array();
	private $meta       = array();
	private $transients = array();
	private $requests   = array();
	private $status     = 201;
	private $caps       = array();

	protected function set_up() {
		parent::set_up();
		Settings::flush();
		$this->options = $this->meta = $this->transients = $this->requests = array();
		$this->status  = 201;
		$this->caps    = array( 1 => true, 2 => true );
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'wp_parse_url' )->alias( function ( $url, $component = -1 ) { return parse_url( $url, $component ); } );
		Functions\when( 'wp_json_encode' )->alias( function ( $v, $f = 0 ) { return json_encode( $v, $f ); } );
		Functions\when( 'get_option' )->alias( function ( $k, $d = false ) { return $this->options[ $k ] ?? $d; } );
		Functions\when( 'add_option' )->alias( function ( $k, $v, $unused = '', $autoload = null ) {
			if ( isset( $this->options[ $k ] ) ) {
				return false;
			}
			$this->options[ $k ]                = $v;
			$this->options[ 'autoload:' . $k ] = $autoload;
			return true;
		} );
		Functions\when( 'get_user_meta' )->alias( function ( $id, $k ) { return $this->meta[ $id ][ $k ] ?? ''; } );
		Functions\when( 'update_user_meta' )->alias( function ( $id, $k, $v ) { $this->meta[ $id ][ $k ] = $v; return true; } );
		Functions\when( 'delete_user_meta' )->alias( function ( $id, $k ) { unset( $this->meta[ $id ][ $k ] ); return true; } );
		Functions\when( 'get_current_blog_id' )->justReturn( 1 );
		Functions\when( 'get_site_transient' )->alias( function ( $k ) { return $this->transients[ $k ] ?? false; } );
		Functions\when( 'set_site_transient' )->alias( function ( $k, $v ) { $this->transients[ $k ] = $v; return true; } );
		Functions\when( 'get_users' )->alias( function () { return array_keys( $this->meta ); } );
		Functions\when( 'get_userdata' )->alias( function ( $id ) { return isset( $this->caps[ $id ] ) ? (object) array( 'ID' => $id ) : false; } );
		Functions\when( 'user_can' )->alias( function ( $id ) { return ! empty( $this->caps[ $id ] ); } );
		Functions\when( 'apply_filters' )->returnArg( 2 );
		Functions\when( '__' )->returnArg();
		Functions\when( '_n' )->alias( function ( $one, $many, $n ) { return 1 === $n ? $one : $many; } );
		Functions\when( 'get_bloginfo' )->justReturn( 'Example' );
		Functions\when( 'wp_specialchars_decode' )->returnArg();
		Functions\when( 'sanitize_key' )->alias( function ( $k ) { return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( $k ) ); } );
		Functions\when( 'wp_remote_retrieve_response_code' )->alias( function ( $r ) { return $r['response']['code']; } );
		Functions\when( 'wp_safe_remote_post' )->alias( function ( $url, $args ) {
			$this->requests[] = array( $url, $args );
			return array( 'response' => array( 'code' => $this->status ) );
		} );
	}

	public function hosts() {
		return array(
			array( 'https://fcm.googleapis.com/fcm/send/abc:def', true ),
			array( 'https://updates.push.services.mozilla.com/wpush/v2/gAAA', true ),
			array( 'https://push.services.mozilla.com/x', true ),
			array( 'https://web.push.apple.com/QOx', true ),
			array( 'https://api.push.apple.com/x', true ),
			array( 'https://wns2-by3p.notify.windows.com/w/?token=abc', true ),
			array( 'https://FCM.googleapis.com/fcm/send/x', true ),
			array( 'http://fcm.googleapis.com/fcm/send/x', false ),
			array( 'https://fcm.googleapis.com:8443/fcm/send/x', false ),
			array( 'https://user@fcm.googleapis.com/fcm/send/x', false ),
			array( 'https://user:pw@fcm.googleapis.com/x', false ),
			array( 'https://evil.com@fcm.googleapis.com/x', false ),
			array( 'https://fcm.googleapis.com.evil.com/x', false ),
			array( 'https://evilfcm.googleapis.com/x', false ),
			array( 'https://x.fcm.googleapis.com/x', false ),
			array( 'https://evilnotify.windows.com/x', false ),
			array( 'https://notify.windows.com.evil.com/x', false ),
			array( 'https://127.0.0.1/x', false ),
			array( 'https://example.com/x', false ),
			array( 'ftp://fcm.googleapis.com/x', false ),
			array( 'https://fcm.googleapis.com/x#frag', false ),
			array( 'https://fcm.googleapis.com\\@evil.com/x', false ),
			array( '//fcm.googleapis.com/x', false ),
			array( 'https://fcm.googleapis.com/' . str_repeat( 'a', 1100 ), false ),
		);
	}

	/**
	 * @dataProvider hosts
	 */
	public function test_endpoint_hosts( $endpoint, $ok ) {
		$this->assertSame( $ok, Subscriptions::valid_endpoint( $endpoint ) );
	}

	public function test_check_keys() {
		$endpoint = 'https://fcm.googleapis.com/fcm/send/x';
		$this->assertIsArray( Subscriptions::check( $endpoint, self::P256DH, self::AUTH ) );
		$this->assertSame( 'endpoint', Subscriptions::check( 'https://example.com/', self::P256DH, self::AUTH ) );
		$this->assertSame( 'p256dh', Subscriptions::check( $endpoint, Crypto::b64url_encode( "\x04" . str_repeat( "\x01", 64 ) ), self::AUTH ) );
		$this->assertSame( 'p256dh', Subscriptions::check( $endpoint, substr( self::P256DH, 0, 40 ), self::AUTH ) );
		$this->assertSame( 'p256dh', Subscriptions::check( $endpoint, 'not base64!', self::AUTH ) );
		$this->assertSame( 'auth', Subscriptions::check( $endpoint, self::P256DH, Crypto::b64url_encode( str_repeat( 'a', 15 ) ) ) );
		$this->assertSame( 'auth', Subscriptions::check( $endpoint, self::P256DH, Crypto::b64url_encode( str_repeat( 'a', 17 ) ) ) );
	}

	public function test_add_keeps_five_and_replaces_same_endpoint() {
		for ( $i = 1; $i <= 7; $i++ ) {
			Subscriptions::add( 1, Subscriptions::check( 'https://fcm.googleapis.com/fcm/send/' . $i, self::P256DH, self::AUTH ), 100 + $i );
		}
		Subscriptions::add( 1, Subscriptions::check( 'https://fcm.googleapis.com/fcm/send/7', self::P256DH, self::AUTH ), 500 );
		$subs = Subscriptions::for_user( 1 );
		$this->assertCount( 5, $subs );
		$this->assertSame( 'https://fcm.googleapis.com/fcm/send/3', $subs[0]['endpoint'] );
		$this->assertSame( 500, $subs[4]['added'] );
		$this->assertTrue( Subscriptions::remove( 1, Subscriptions::id( 'https://fcm.googleapis.com/fcm/send/3' ) ) );
		$this->assertFalse( Subscriptions::remove( 1, 'nope' ) );
		$this->assertCount( 4, Subscriptions::for_user( 1 ) );
	}

	public function test_vapid_keys_are_made_once_and_not_autoloaded() {
		$public = Vapid::public_key();
		$point  = Crypto::b64url_decode( $public );
		$this->assertSame( 65, strlen( $point ) );
		$this->assertSame( "\x04", $point[0] );
		$this->assertFalse( $this->options['autoload:swph_push_vapid'] );
		$this->assertSame( $public, Vapid::public_key() );
		$this->assertStringContainsString( 'PRIVATE KEY', $this->options['swph_push_vapid']['private'] );
	}

	public function test_jwt_shape_and_signature() {
		$now   = 1700000000;
		$keys  = Vapid::keys();
		$token = Vapid::token( 'https://updates.push.services.mozilla.com/wpush/v2/abc?x=1', $keys['private'], $now );
		$parts = explode( '.', $token );
		$this->assertCount( 3, $parts );
		$this->assertSame( array( 'typ' => 'JWT', 'alg' => 'ES256' ), json_decode( Crypto::b64url_decode( $parts[0] ), true ) );
		$claims = json_decode( Crypto::b64url_decode( $parts[1] ), true );
		$this->assertSame( 'https://updates.push.services.mozilla.com', $claims['aud'] );
		$this->assertSame( 'https://baltorotech.com', $claims['sub'] );
		$this->assertLessThanOrEqual( $now + 12 * 3600, $claims['exp'] );
		$this->assertGreaterThan( $now, $claims['exp'] );
		$raw = Crypto::b64url_decode( $parts[2] );
		$this->assertSame( 64, strlen( $raw ) );
		$public = Crypto::public_key( Crypto::b64url_decode( $keys['public'] ) );
		$this->assertSame( 1, openssl_verify( $parts[0] . '.' . $parts[1], PushCryptoTest::raw_to_der( $raw ), $public, OPENSSL_ALGO_SHA256 ) );

		$header = Vapid::authorization( 'https://fcm.googleapis.com/fcm/send/x', $now );
		$this->assertMatchesRegularExpression( '/^vapid t=[\w-]+\.[\w-]+\.[\w-]+, k=' . preg_quote( $keys['public'], '/' ) . '$/', $header );
	}

	public function test_event_sends_to_capable_users_once_an_hour() {
		Subscriptions::add( 1, Subscriptions::check( 'https://fcm.googleapis.com/fcm/send/a', self::P256DH, self::AUTH ), 1 );
		Subscriptions::add( 2, Subscriptions::check( 'https://web.push.apple.com/b', self::P256DH, self::AUTH ), 1 );
		$this->caps[2] = false;

		Sender::on_event( 'malware_found', array( 'count' => 3 ) );
		$this->assertCount( 1, $this->requests );
		list( $url, $args ) = $this->requests[0];
		$this->assertSame( 'https://fcm.googleapis.com/fcm/send/a', $url );
		$this->assertSame( 0, $args['redirection'] );
		$this->assertSame( 5, $args['timeout'] );
		$this->assertSame( 'BaltoroSecureMySite/' . SWPH_VERSION, $args['user-agent'] );
		$this->assertSame( '86400', $args['headers']['TTL'] );
		$this->assertSame( 'high', $args['headers']['Urgency'] );
		$this->assertSame( 'aes128gcm', $args['headers']['Content-Encoding'] );
		$this->assertStringStartsWith( 'vapid t=', $args['headers']['Authorization'] );
		$this->assertGreaterThan( 86 + 16, strlen( $args['body'] ) );

		Sender::on_event( 'malware_found', array( 'count' => 4 ) );
		$this->assertCount( 1, $this->requests, 'Once an hour per type.' );
		Sender::on_event( 'attack_spike', array( 'blocked' => 60, 'minutes' => 10 ) );
		$this->assertCount( 2, $this->requests );
		$this->assertSame( 'normal', $this->requests[1][1]['headers']['Urgency'] );
		Sender::on_event( 'login_lockouts', array( 'count' => 3 ) );
		$this->assertCount( 2, $this->requests, 'Digest-only events are not pushed.' );
	}

	public function test_known_flaws_are_pushed_only_when_serious() {
		Subscriptions::add( 1, Subscriptions::check( 'https://fcm.googleapis.com/fcm/send/a', self::P256DH, self::AUTH ), 1 );
		Sender::on_event( 'vulnerable_found', array( 'count' => 2, 'serious' => 0 ) );
		$this->assertCount( 0, $this->requests );
		Sender::on_event( 'vulnerable_found', array( 'count' => 2, 'serious' => 1 ) );
		$this->assertCount( 1, $this->requests );
	}

	public function test_gone_subscription_is_removed() {
		Subscriptions::add( 1, Subscriptions::check( 'https://fcm.googleapis.com/fcm/send/a', self::P256DH, self::AUTH ), 1 );
		$this->status = 410;
		$this->assertSame( 0, Sender::test( 1 ) );
		$this->assertSame( array(), Subscriptions::for_user( 1 ) );
	}

	public function test_messages_have_no_names_and_known_codes() {
		foreach ( array_keys( Sender::EVENTS ) as $type ) {
			$message = Sender::message( $type, array( 'count' => 2, 'role' => 'administrator', 'blocked' => 50, 'minutes' => 10, 'key' => 'firewall_mode' ) );
			$this->assertSame( array( 't', 'b', 'c' ), array_keys( $message ) );
			$this->assertMatchesRegularExpression( '/^[dmafhnpv]$/', $message['c'] );
			$this->assertStringStartsWith( 'Example: ', $message['t'] );
		}
	}

	public function test_worker_has_fixed_page_list() {
		$worker = file_get_contents( dirname( __DIR__, 2 ) . '/assets/js/push-sw.js' );
		$this->assertStringContainsString( "url.origin !== self.location.origin", $worker );
		$this->assertStringNotContainsString( 'data.url', $worker );
		$this->assertStringNotContainsString( 'eval(', $worker );
	}
}
