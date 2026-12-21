<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Playground;
use SWPH\Tests\TestCase;

class PlaygroundTest extends TestCase {

	private $software;

	protected function set_up() {
		parent::set_up();
		$this->software = $_SERVER['SERVER_SOFTWARE'] ?? null;
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
	}

	protected function tear_down() {
		if ( null === $this->software ) {
			unset( $_SERVER['SERVER_SOFTWARE'] );
		} else {
			$_SERVER['SERVER_SOFTWARE'] = $this->software;
		}
		parent::tear_down();
	}

	public function test_detects_playground() {
		$_SERVER['SERVER_SOFTWARE'] = 'PHP.wasm';
		$this->assertTrue( Playground::is() );
	}

	public function test_real_servers_are_not_playground() {
		foreach ( array( 'Apache/2.4.58 (Ubuntu)', 'nginx/1.25', 'LiteSpeed', 'php.wasm-like' ) as $software ) {
			$_SERVER['SERVER_SOFTWARE'] = $software;
			$this->assertFalse( Playground::is(), $software );
		}
		unset( $_SERVER['SERVER_SOFTWARE'] );
		$this->assertFalse( Playground::is() );
	}
}
