<?php
/**
 * @package SWPH
 */

namespace SWPH\Tests\Unit;

use SWPH\Tests\TestCase;

/**
 * WordPress looks for plugin files in the plugin's folder and one folder
 * below, and its Activate button after an install uses the first by name.
 */
final class PluginHeaderTest extends TestCase {

	public function test_only_the_main_file_looks_like_a_plugin_to_wordpress() {
		$root  = dirname( __DIR__, 2 );
		$found = array();
		foreach ( array_merge( (array) glob( $root . '/*.php' ), (array) glob( $root . '/*/*.php' ) ) as $file ) {
			$path = substr( (string) $file, strlen( $root ) + 1 );
			// Not in the free plugin's zip.
			if ( preg_match( '#^(pro|build|vendor|tests|tools|docs|node_modules)/#', $path ) ) {
				continue;
			}
			if ( preg_match( '/^(?:[ \t]*<\?php)?[ \t\/*#@]*Plugin Name:/mi', (string) file_get_contents( (string) $file, false, null, 0, 8192 ) ) ) {
				$found[] = $path;
			}
		}
		$this->assertSame( array( 'baltoro-secure-my-site.php' ), $found );
	}
}
