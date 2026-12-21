<?php
namespace SWPH\Tests\Unit;

use SWPH\Push\Crypto;
use SWPH\Tests\TestCase;

class PushCryptoTest extends TestCase {

	// RFC 8291, Appendix A.
	const AS_PUBLIC  = 'BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8';
	const AS_PRIVATE = 'yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw';
	const UA_PUBLIC  = 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4';
	const UA_PRIVATE = 'q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94';
	const SALT       = 'DGv6ra1nlYgDCS1FRnbzlw';
	const AUTH       = 'BTBZMqHH6r4Tts7J_aSIgg';
	const MESSAGE    = 'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN';

	public function test_encrypt_matches_rfc_8291_example() {
		$sender = Crypto::private_key_pem( Crypto::b64url_decode( self::AS_PRIVATE ), Crypto::b64url_decode( self::AS_PUBLIC ) );
		$body   = Crypto::encrypt(
			'When I grow up, I want to be a watermelon',
			Crypto::b64url_decode( self::UA_PUBLIC ),
			Crypto::b64url_decode( self::AUTH ),
			$sender,
			Crypto::b64url_decode( self::SALT )
		);
		$this->assertSame( self::MESSAGE, Crypto::b64url_encode( (string) $body ) );
	}

	public function test_random_message_decrypts_with_browser_key() {
		$ua_pem  = Crypto::private_key_pem( Crypto::b64url_decode( self::UA_PRIVATE ), Crypto::b64url_decode( self::UA_PUBLIC ) );
		$ua_pub  = Crypto::b64url_decode( self::UA_PUBLIC );
		$auth    = Crypto::b64url_decode( self::AUTH );
		$body    = Crypto::encrypt( '{"t":"x"}', $ua_pub, $auth );
		$salt    = substr( $body, 0, 16 );
		$this->assertSame( 4096, unpack( 'N', substr( $body, 16, 4 ) )[1] );
		$this->assertSame( 65, ord( $body[20] ) );
		$as_pub  = substr( $body, 21, 65 );
		$secret  = openssl_pkey_derive( Crypto::public_key( $as_pub ), openssl_pkey_get_private( $ua_pem ), 32 );
		$ikm     = hash_hkdf( 'sha256', $secret, 32, "WebPush: info\0" . $ua_pub . $as_pub, $auth );
		$cek     = hash_hkdf( 'sha256', $ikm, 16, "Content-Encoding: aes128gcm\0", $salt );
		$nonce   = hash_hkdf( 'sha256', $ikm, 12, "Content-Encoding: nonce\0", $salt );
		$records = substr( $body, 86 );
		$plain   = openssl_decrypt( substr( $records, 0, -16 ), 'aes-128-gcm', $cek, OPENSSL_RAW_DATA, $nonce, substr( $records, -16 ) );
		$this->assertSame( "{\"t\":\"x\"}\x02", $plain );
	}

	public function test_encrypt_refuses_bad_keys() {
		$this->assertNull( Crypto::encrypt( 'x', str_repeat( "\x04", 65 ), str_repeat( 'a', 16 ) ) );
		$this->assertNull( Crypto::encrypt( 'x', Crypto::b64url_decode( self::UA_PUBLIC ), 'short' ) );
	}

	public function test_base64url() {
		$this->assertSame( '-_8', Crypto::b64url_encode( "\xfb\xff" ) );
		$this->assertSame( "\xfb\xff", Crypto::b64url_decode( '-_8' ) );
		$this->assertSame( "\xfb\xff", Crypto::b64url_decode( '-_8=' ) );
		$this->assertNull( Crypto::b64url_decode( '+/8' ) );
		$this->assertNull( Crypto::b64url_decode( '' ) );
		$this->assertNull( Crypto::b64url_decode( 'ab cd' ) );
	}

	public function test_valid_point() {
		$this->assertTrue( Crypto::valid_point( Crypto::b64url_decode( self::UA_PUBLIC ) ) );
		$this->assertFalse( Crypto::valid_point( "\x04" . str_repeat( "\x01", 64 ) ), 'Not on the curve.' );
		$this->assertFalse( Crypto::valid_point( "\x03" . substr( Crypto::b64url_decode( self::UA_PUBLIC ), 1 ) ) );
		$this->assertFalse( Crypto::valid_point( substr( Crypto::b64url_decode( self::UA_PUBLIC ), 0, 33 ) ) );
	}

	public function test_der_to_raw() {
		$key = openssl_pkey_get_private( Crypto::new_private_key() );
		for ( $i = 0; $i < 20; $i++ ) {
			openssl_sign( 'message ' . $i, $der, $key, OPENSSL_ALGO_SHA256 );
			$raw = Crypto::der_to_raw( $der );
			$this->assertSame( 64, strlen( $raw ) );
			$this->assertSame( $der, self::raw_to_der( $raw ) );
		}
		$this->assertNull( Crypto::der_to_raw( 'junk' ) );
	}

	/**
	 * Rebuild DER from r||s, to check the conversion keeps both numbers.
	 */
	public static function raw_to_der( string $raw ): string {
		$ints = '';
		foreach ( str_split( $raw, 32 ) as $int ) {
			$int = ltrim( $int, "\0" );
			if ( ord( $int[0] ) > 0x7f ) {
				$int = "\0" . $int;
			}
			$ints .= "\x02" . chr( strlen( $int ) ) . $int;
		}
		return "\x30" . chr( strlen( $ints ) ) . $ints;
	}
}
