<?php
namespace SWPH\Tests\Unit;

use SWPH\Admin\Brand;
use SWPH\Tests\TestCase;

/**
 * The number of protections we advertise is the number HARDENING.md lists.
 */
class ProtectionCountTest extends TestCase {

	private function file( string $name ): string {
		return (string) file_get_contents( dirname( __DIR__, 2 ) . '/' . $name );
	}

	public function test_count_matches_the_numbered_list() {
		preg_match_all( '/^(\d+)\. \*\*/m', $this->file( 'HARDENING.md' ), $found );
		$this->assertSame( range( 1, Brand::PROTECTIONS ), array_map( 'intval', $found[1] ) );
	}

	/**
	 * @dataProvider places
	 */
	public function test_every_place_uses_the_same_count( string $name ) {
		preg_match_all( '/\b(\d+) (?:free )?protections\b/', $this->file( $name ), $found );
		$this->assertNotEmpty( $found[1], $name . ' says how many protections there are' );
		$this->assertSame( array( (string) Brand::PROTECTIONS ), array_values( array_unique( $found[1] ) ) );
	}

	public function places(): array {
		return array(
			'plugin header' => array( 'baltoro-secure-my-site.php' ),
			'readme.txt'    => array( 'readme.txt' ),
			'README.md'     => array( 'README.md' ),
		);
	}
}
