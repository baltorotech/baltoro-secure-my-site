<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Plugin;
use SWPH\Tests\TestCase;

class PluginTest extends TestCase {

	public function test_recovery_mode_off_by_default() {
		$this->assertFalse( Plugin::in_recovery_mode() );
	}

	public function test_boot_loads_filtered_modules_once() {
		Functions\when( 'load_plugin_textdomain' )->justReturn( true );
		Functions\when( 'plugin_basename' )->justReturn( 'baltoro-secure-my-site/baltoro-secure-my-site.php' );
		Functions\when( 'do_action' )->justReturn( null );
		FakeModule::$registered = 0;
		Functions\expect( 'apply_filters' )->once()->with( 'swph_modules', \Mockery::type( 'array' ) )->andReturn( array( FakeModule::class, 'NotAClass', \stdClass::class ) );

		Plugin::boot();
		Plugin::boot();

		$this->assertSame( 1, FakeModule::$registered );
	}
}

class FakeModule implements \SWPH\Module {
	public static $registered = 0;

	public function register(): void {
		self::$registered++;
	}
}
