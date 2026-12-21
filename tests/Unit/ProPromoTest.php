<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Admin\ProPromo;
use SWPH\Tests\TestCase;

class ProPromoTest extends TestCase {

	public function test_note_waits_two_weeks_after_install() {
		Functions\when( 'get_user_meta' )->justReturn( '' );
		$installed = 1000000;
		$this->assertFalse( ProPromo::note_due( $installed, $installed + 13 * DAY_IN_SECONDS, 1 ) );
		$this->assertTrue( ProPromo::note_due( $installed, $installed + 14 * DAY_IN_SECONDS, 1 ) );
	}

	public function test_dismissed_note_stays_hidden() {
		Functions\when( 'get_user_meta' )->justReturn( '1700000000' );
		$this->assertFalse( ProPromo::note_due( 0, 100 * DAY_IN_SECONDS, 1 ) );
	}

	public function test_link_is_tagged_with_the_touchpoint_only() {
		Functions\when( 'sanitize_key' )->returnArg();
		Functions\when( 'add_query_arg' )->alias(
			function ( $args, $url ) {
				return $url . '?' . http_build_query( $args );
			}
		);
		$this->assertSame( 'https://baltorotech.com/plugins/baltoro-secure-my-site-pro/?utm_source=plugin&utm_medium=free&utm_content=widget', ProPromo::link( 'widget' ) );
	}

	public function test_install_time_is_kept_once_set() {
		Functions\when( 'get_site_option' )->justReturn( 1234 );
		Functions\expect( 'add_site_option' )->never();
		$this->assertSame( 1234, ProPromo::installed_at() );
	}
}
