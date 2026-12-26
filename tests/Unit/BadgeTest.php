<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Badge;
use SWPH\Settings;
use SWPH\Tests\TestCase;

class BadgeTest extends TestCase {

	protected function set_up() {
		parent::set_up();
		Settings::flush();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'esc_attr' )->returnArg();
		Functions\when( 'esc_attr__' )->returnArg();
		Functions\when( 'esc_url' )->returnArg();
		Functions\when( 'plugins_url' )->alias( function ( $path ) { return 'https://example.com/wp-content/plugins/baltoro-secure-my-site/' . $path; } );
	}

	protected function tear_down() {
		Settings::flush();
		parent::tear_down();
	}

	private function register_with( array $stored ) {
		Functions\when( 'get_option' )->justReturn( $stored );
		( new Badge() )->register();
	}

	public function test_tag_is_always_on_and_badge_is_opt_in() {
		$this->register_with( array() );
		$this->assertNotFalse( has_action( 'wp_head', array( Badge::class, 'generator' ) ) );
		$this->assertFalse( has_action( 'wp_footer', array( Badge::class, 'badge' ) ) );
		$this->assertSame( array( 'show_badge' => false ), Badge::defaults( array() ) );
	}

	public function test_badge_switch_adds_the_badge() {
		$this->register_with( array( 'show_badge' => true ) );
		$this->assertNotFalse( has_action( 'wp_footer', array( Badge::class, 'badge' ) ) );
	}

	public function test_filter_removes_the_tag() {
		\Brain\Monkey\Filters\expectApplied( 'swph_generator_tag' )->once()->with( true )->andReturn( false );
		ob_start();
		Badge::generator();
		$this->assertSame( '', ob_get_clean() );
	}

	public function test_generator_names_the_plugin_without_a_version() {
		ob_start();
		Badge::generator();
		$this->assertSame( '<meta name="generator" content="Baltoro Secure My Site" />' . "\n", ob_get_clean() );
	}

	public function test_badge_carries_the_plugin_path_and_a_nofollow_link() {
		ob_start();
		Badge::badge();
		$html = ob_get_clean();
		$this->assertStringContainsString( '/wp-content/plugins/baltoro-secure-my-site/assets/img/badge.svg"', $html );
		$this->assertStringContainsString( 'rel="nofollow noopener"', $html );
		$this->assertStringNotContainsString( SWPH_VERSION, $html );
		$this->assertFileExists( SWPH_DIR . 'assets/img/badge.svg' );
	}
}
