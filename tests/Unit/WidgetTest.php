<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Admin\Widget;
use SWPH\Score\Checks;
use SWPH\Tests\TestCase;

class WidgetTest extends TestCase {

	private function check( $title, $status, $weight ) {
		return array( 'group' => 'login', 'title' => $title, 'status' => $status, 'weight' => $weight );
	}

	public function test_failures_come_first_heaviest_first() {
		$checks = array(
			$this->check( 'warn heavy', Checks::WARN, 5 ),
			$this->check( 'fail light', Checks::FAIL, 2 ),
			$this->check( 'pass', Checks::PASS, 5 ),
			$this->check( 'fail heavy', Checks::FAIL, 5 ),
			$this->check( 'info', Checks::INFO, 0 ),
		);
		$titles = array_column( Widget::top( $checks ), 'title' );
		$this->assertSame( array( 'fail heavy', 'fail light', 'warn heavy' ), $titles );
	}

	public function test_ties_keep_catalogue_order_and_limit_applies() {
		$checks = array();
		foreach ( range( 1, 6 ) as $i ) {
			$checks[] = $this->check( "f$i", Checks::FAIL, 3 );
		}
		$this->assertSame( array( 'f1', 'f2', 'f3' ), array_column( Widget::top( $checks ), 'title' ) );
		$this->assertSame( array( 'f1' ), array_column( Widget::top( $checks, 1 ), 'title' ) );
		$this->assertArrayNotHasKey( '_pos', Widget::top( $checks )[0] );
	}

	public function test_nothing_open_gives_an_empty_list() {
		$checks = array(
			$this->check( 'pass', Checks::PASS, 5 ),
			$this->check( 'zero weight warn', Checks::WARN, 0 ),
		);
		$this->assertSame( array(), Widget::top( $checks ) );
	}

	public function test_super_admins_and_sites_do_not_share_a_saved_score() {
		$saved = array();
		$super = true;
		$blog  = 1;
		Functions\when( 'is_multisite' )->justReturn( true );
		Functions\when( 'is_plugin_active_for_network' )->justReturn( false );
		Functions\when( 'plugin_basename' )->justReturn( 'x/x.php' );
		Functions\when( 'get_current_blog_id' )->alias( function () use ( &$blog ) { return $blog; } );
		Functions\when( 'current_user_can' )->alias( function () use ( &$super ) { return $super; } );
		Functions\when( 'set_site_transient' )->alias( function ( $k, $v ) use ( &$saved ) { $saved[ $k ] = $v; return true; } );
		Functions\when( 'delete_site_transient' )->alias( function ( $k ) use ( &$saved ) { unset( $saved[ $k ] ); return true; } );
		Widget::store( array( $this->check( 'secret', Checks::FAIL, 5 ) ) );
		$super = false;
		Widget::store( array( $this->check( 'plain', Checks::FAIL, 5 ) ) );
		$blog = 2;
		Widget::store( array( $this->check( 'other site', Checks::FAIL, 5 ) ) );
		$this->assertCount( 3, $saved );
		$blog = 1;
		Widget::maybe_flush( 'swph_settings' );
		$this->assertSame( array( 'other site' ), array_column( reset( $saved )['top'], 'title' ), 'both copies of this site are dropped' );
		$this->assertCount( 1, $saved );
	}

	public function test_only_our_options_clear_the_saved_score() {
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\expect( 'delete_site_transient' )->once()->with( Widget::CACHE );
		Widget::maybe_flush( 'swph_settings' );
		Widget::maybe_flush( 'blogname' );
		Widget::maybe_flush( '_site_transient_swph_score_cache' );
		$this->addToAssertionCount( 1 );
	}

	private function updates( $new ) {
		Functions\when( 'plugin_basename' )->justReturn( 'baltoro-secure-my-site/baltoro-secure-my-site.php' );
		$response = null === $new ? array() : array( 'baltoro-secure-my-site/baltoro-secure-my-site.php' => (object) array( 'new_version' => $new ) );
		Functions\when( 'get_site_transient' )->justReturn( (object) array( 'response' => $response ) );
	}

	public function test_a_newer_version_is_offered() {
		$this->updates( '99.0.0' );
		$this->assertSame( '99.0.0', Widget::update_available() );
	}

	public function test_no_update_when_up_to_date_or_unchecked() {
		$this->updates( null );
		$this->assertSame( '', Widget::update_available() );
		$this->updates( SWPH_VERSION );
		$this->assertSame( '', Widget::update_available() );
		Functions\when( 'get_site_transient' )->justReturn( false );
		$this->assertSame( '', Widget::update_available() );
	}
}
