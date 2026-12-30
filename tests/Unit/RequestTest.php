<?php
namespace SWPH\Tests\Unit;

use SWPH\Request;
use SWPH\Tests\TestCase;

/**
 * Direct tests for the address and CIDR helpers behind the trusted-proxy
 * and allow-list settings.
 */
class RequestTest extends TestCase {

	/**
	 * @dataProvider valid_ranges
	 *
	 * @param string $range Address or range that must be accepted.
	 */
	public function test_valid_range_accepts_addresses_and_cidr_ranges( $range ) {
		$this->assertTrue( Request::valid_range( $range ), $range );
	}

	public function valid_ranges() {
		return array(
			'IPv4 address'       => array( '192.0.2.1' ),
			'IPv4 /1'            => array( '128.0.0.0/1' ),
			'IPv4 /24'           => array( '192.0.2.0/24' ),
			'IPv4 /32'           => array( '192.0.2.1/32' ),
			'IPv6 address'       => array( '2001:db8::1' ),
			'IPv6 /1'            => array( '8000::/1' ),
			'IPv6 /64'           => array( '2001:db8::/64' ),
			'IPv6 /128'          => array( '2001:db8::1/128' ),
			'surrounding spaces' => array( ' 192.0.2.0/24 ' ),
		);
	}

	/**
	 * @dataProvider invalid_ranges
	 *
	 * @param string $range Address or range that must be refused.
	 */
	public function test_valid_range_refuses_junk_and_out_of_bounds_prefixes( $range ) {
		$this->assertFalse( Request::valid_range( $range ), $range );
	}

	public function invalid_ranges() {
		return array(
			'empty'                => array( '' ),
			'only spaces'          => array( '   ' ),
			'not an address'       => array( 'example.com' ),
			'IPv4 octet too big'   => array( '192.0.2.256' ),
			'IPv6 group too long'  => array( '2001:db8::12345' ),
			'IPv4 /0'              => array( '0.0.0.0/0' ),
			'IPv4 /33'             => array( '192.0.2.0/33' ),
			'IPv6 /0'              => array( '::/0' ),
			'IPv6 /129'            => array( '2001:db8::/129' ),
			'missing prefix'       => array( '192.0.2.0/' ),
			'word prefix'          => array( '192.0.2.0/abc' ),
			'negative prefix'      => array( '192.0.2.0/-1' ),
			'space before slash'   => array( '192.0.2.0 /24' ),
			'space after slash'    => array( '192.0.2.0/ 24' ),
			'extra slash segment'  => array( '192.0.2.0/24/1' ),
		);
	}

	public function test_ip_in_matches_inside_outside_and_on_the_boundary() {
		$ranges = array( '192.0.2.0/24' );
		$this->assertTrue( Request::ip_in( '192.0.2.0', $ranges ), 'first address in the range' );
		$this->assertTrue( Request::ip_in( '192.0.2.1', $ranges ) );
		$this->assertTrue( Request::ip_in( '192.0.2.255', $ranges ), 'last address in the range' );
		$this->assertFalse( Request::ip_in( '192.0.1.255', $ranges ), 'just below the range' );
		$this->assertFalse( Request::ip_in( '192.0.3.0', $ranges ), 'just above the range' );
	}

	public function test_ip_in_matches_a_plain_address_and_any_of_several_ranges() {
		$this->assertTrue( Request::ip_in( '192.0.2.1', array( '192.0.2.1' ) ) );
		$this->assertFalse( Request::ip_in( '192.0.2.2', array( '192.0.2.1' ) ) );
		$this->assertTrue( Request::ip_in( '198.51.100.9', array( '192.0.2.0/24', '198.51.100.0/24' ) ) );
		$this->assertFalse( Request::ip_in( '203.0.113.9', array( '192.0.2.0/24', '198.51.100.0/24' ) ) );
		$this->assertFalse( Request::ip_in( '192.0.2.1', array() ), 'no ranges, no match' );
	}

	public function test_ip_in_handles_non_byte_aligned_prefixes() {
		// 192.0.2.128/25 covers .128 to .255 only.
		$this->assertFalse( Request::ip_in( '192.0.2.127', array( '192.0.2.128/25' ) ) );
		$this->assertTrue( Request::ip_in( '192.0.2.128', array( '192.0.2.128/25' ) ) );
		$this->assertTrue( Request::ip_in( '192.0.2.255', array( '192.0.2.128/25' ) ) );
	}

	public function test_ip_in_ipv6() {
		$ranges = array( '2001:db8::/64' );
		$this->assertTrue( Request::ip_in( '2001:db8::1', $ranges ) );
		$this->assertTrue( Request::ip_in( '2001:db8:0:0:ffff:ffff:ffff:ffff', $ranges ), 'last address in the range' );
		$this->assertFalse( Request::ip_in( '2001:db8:0:1::1', $ranges ), 'next /64' );
		$this->assertTrue( Request::ip_in( '2001:db8::1', array( '2001:db8::1/128' ) ) );
		$this->assertFalse( Request::ip_in( '2001:db8::2', array( '2001:db8::1/128' ) ) );
	}

	public function test_ip_in_never_matches_across_address_families() {
		$this->assertFalse( Request::ip_in( '192.0.2.1', array( '2001:db8::/64' ) ), 'IPv4 against an IPv6 range' );
		$this->assertFalse( Request::ip_in( '2001:db8::1', array( '192.0.2.0/24' ) ), 'IPv6 against an IPv4 range' );
		$this->assertFalse( Request::ip_in( '::ffff:192.0.2.1', array( '192.0.2.0/24' ) ), 'IPv4-mapped IPv6 is still IPv6 here' );
	}

	public function test_ip_in_ignores_invalid_ranges_and_addresses() {
		$this->assertFalse( Request::ip_in( 'not-an-ip', array( '192.0.2.0/24' ) ) );
		$this->assertFalse( Request::ip_in( '', array( '192.0.2.0/24' ) ) );
		$this->assertFalse( Request::ip_in( '192.0.2.1', array( 'junk', '192.0.2.0/33', '0.0.0.0/0' ) ) );
		$this->assertTrue( Request::ip_in( '192.0.2.1', array( 'junk', ' 192.0.2.0/24 ' ) ), 'a valid range still matches next to junk' );
	}
}
