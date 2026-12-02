<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use SWPH\Settings;
use SWPH\Tests\TestCase;

class SettingsTest extends TestCase {

	private $stored = array();

	protected function set_up() {
		parent::set_up();
		Settings::flush();
		$this->stored = array();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'get_option' )->alias( function () { return $this->stored; } );
		Functions\when( 'update_option' )->alias( function ( $name, $value ) { $this->stored = $value; return true; } );
		Functions\when( 'do_action' )->justReturn( null );
		Filters\expectApplied( 'swph_setting_defaults' )->andReturn( array( 'lockout_attempts' => 5, 'module_login' => true ) );
	}

	public function test_returns_defaults() {
		$this->assertSame( 5, Settings::get( 'lockout_attempts' ) );
		$this->assertSame( 'x', Settings::get( 'unknown', 'x' ) );
	}

	public function test_set_and_reset() {
		$this->assertTrue( Settings::set( 'lockout_attempts', 3 ) );
		$this->assertSame( 3, Settings::get( 'lockout_attempts' ) );
		Settings::reset();
		$this->assertSame( 5, Settings::get( 'lockout_attempts' ) );
	}

	public function test_rejects_unknown_keys() {
		$this->assertFalse( Settings::set( 'evil', 1 ) );
		$this->assertArrayNotHasKey( 'evil', $this->stored );
	}

	public function test_constant_disables_module() {
		$this->assertTrue( Settings::module_enabled( 'login' ) );
		define( 'SWPH_DISABLE_LOGIN', true );
		$this->assertFalse( Settings::module_enabled( 'login' ) );
	}
}
