<?php
namespace SWPH\Tests\Unit;

use SWPH\TwoFactor\Totp;
use SWPH\Tests\TestCase;

class TotpTest extends TestCase {

	// RFC 6238 test secret "12345678901234567890" (SHA-1).
	const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

	/**
	 * @dataProvider rfc_vectors
	 */
	public function test_rfc_6238_vectors( $time, $expected ) {
		$this->assertSame( $expected, Totp::code( self::SECRET, intdiv( $time, 30 ) ) );
	}

	public function rfc_vectors() {
		// The RFC gives 8-digit codes; these are the last 6 digits.
		return array(
			array( 59, '287082' ),
			array( 1111111109, '081804' ),
			array( 1111111111, '050471' ),
			array( 1234567890, '005924' ),
			array( 2000000000, '279037' ),
		);
	}

	public function test_base32_round_trip() {
		$raw = random_bytes( 20 );
		$this->assertSame( $raw, Totp::base32_decode( Totp::base32_encode( $raw ) ) );
		$this->assertSame( '12345678901234567890', Totp::base32_decode( strtolower( 'GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ' ) ) );
		$this->assertSame( 32, strlen( Totp::new_secret() ) );
	}

	public function test_verify_accepts_drift_and_refuses_reuse() {
		$now  = 1234567890;
		$step = intdiv( $now, 30 );
		$code = Totp::code( self::SECRET, $step - 1 );
		$this->assertSame( $step - 1, Totp::verify( self::SECRET, $code, 0, $now ) );
		$this->assertNull( Totp::verify( self::SECRET, $code, $step - 1, $now ) );
		$this->assertNull( Totp::verify( self::SECRET, Totp::code( self::SECRET, $step - 2 ), 0, $now ) );
		$this->assertSame( $step, Totp::verify( self::SECRET, substr_replace( Totp::code( self::SECRET, $step ), ' ', 3, 0 ), 0, $now ) );
	}

	public function test_verify_rejects_junk() {
		foreach ( array( '', '12345', '1234567', 'abcdef', "123456\n" ) as $bad ) {
			$this->assertNull( Totp::verify( self::SECRET, $bad, 0, 59 ), var_export( $bad, true ) );
		}
		$this->assertNull( Totp::verify( '', '287082', 0, 59 ) );
	}

	public function test_uri() {
		$uri = Totp::uri( 'ABC', 'me@example.com', 'My Site' );
		$this->assertStringStartsWith( 'otpauth://totp/My%20Site:me%40example.com?secret=ABC&issuer=My%20Site', $uri );
	}
}
