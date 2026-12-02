<?php
namespace SWPH\Tests\Unit;

use SWPH\Tests\TestCase;

class AutoloaderTest extends TestCase {

	public function test_loads_plugin_classes() {
		$this->assertTrue( class_exists( \SWPH\Plugin::class ) );
		$this->assertTrue( interface_exists( \SWPH\Module::class ) );
	}

	public function test_ignores_other_namespaces() {
		\SWPH\Autoloader::load( 'Other\\Thing' );
		$this->assertFalse( class_exists( 'Other\\Thing', false ) );
	}

	public function test_rejects_path_traversal() {
		\SWPH\Autoloader::load( 'SWPH\\..\\..\\etc\\passwd' );
		$this->assertFalse( class_exists( 'SWPH\\..\\..\\etc\\passwd', false ) );
	}
}
