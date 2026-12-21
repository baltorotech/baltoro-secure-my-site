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

	public function test_only_our_options_clear_the_saved_score() {
		Functions\expect( 'delete_site_transient' )->once()->with( Widget::CACHE );
		Widget::maybe_flush( 'swph_settings' );
		Widget::maybe_flush( 'blogname' );
		Widget::maybe_flush( '_site_transient_swph_score_cache' );
		$this->addToAssertionCount( 1 );
	}
}
