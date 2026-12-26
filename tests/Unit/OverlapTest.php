<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Admin\Overlap;
use SWPH\Malware\Scan;
use SWPH\Tests\TestCase;

/**
 * Running next to Wordfence: the screen notes and keeping our scheduled
 * scan away from Wordfence's.
 */
class OverlapTest extends TestCase {

	public function test_scan_times_within_three_hours_of_day_clash() {
		$wf = 1800000000;
		$this->assertTrue( Scan::clashes( $wf + HOUR_IN_SECONDS, array( $wf ) ) );
		$this->assertTrue( Scan::clashes( $wf - 2 * HOUR_IN_SECONDS + 7 * DAY_IN_SECONDS, array( $wf ) ), 'any day, either side' );
		$this->assertFalse( Scan::clashes( $wf + 4 * HOUR_IN_SECONDS, array( $wf ) ) );
		$this->assertFalse( Scan::clashes( $wf, array() ) );
	}

	public function test_our_scan_moves_clear_of_wordfence() {
		$wf    = 1800000000;
		$moved = Scan::clear_time( $wf + 600, array( $wf ) );
		$this->assertFalse( Scan::clashes( $moved, array( $wf ) ) );
		$this->assertGreaterThan( $wf, $moved );
		$this->assertSame( $wf + 5 * HOUR_IN_SECONDS, Scan::clear_time( $wf + 5 * HOUR_IN_SECONDS, array( $wf ) ), 'already clear: unchanged' );
		// Scans every three hours leave no room: it gives up after a day.
		$every = array_map( function ( $h ) use ( $wf ) { return $wf + $h * HOUR_IN_SECONDS; }, range( 0, 21, 3 ) );
		$this->assertLessThanOrEqual( $wf + DAY_IN_SECONDS, Scan::clear_time( $wf, $every ) );
	}

	public function test_wordfence_hooks_are_found_in_cron() {
		Functions\when( 'apply_filters' )->returnArg( 2 );
		Functions\when( '_get_cron_array' )->justReturn(
			array(
				1800000000 => array( 'wordfence_start_scheduled_scan' => array() ),
				1800003600 => array( 'wp_version_check' => array() ),
				1800086400 => array( 'wordfence_start_scheduled_scan' => array() ),
			)
		);
		$this->assertSame( array( 1800000000, 1800086400 ), Scan::other_scans() );
	}

	public function test_no_note_without_wordfence() {
		$this->assertFalse( Overlap::wordfence() );
		ob_start();
		Overlap::render( 'firewall' );
		$this->assertSame( '', ob_get_clean() );
	}

	public function test_no_login_note_without_wordfence() {
		$this->assertFalse( Overlap::wordfence_login() );
		ob_start();
		Overlap::login_note();
		$this->assertSame( '', ob_get_clean() );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_login_note_with_the_separate_login_security_plugin() {
		define( 'WORDFENCE_LS_VERSION', '1.1.15' );
		Functions\when( 'esc_html__' )->returnArg();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'current_user_can' )->justReturn( false );
		ob_start();
		Overlap::login_note();
		$this->assertSame( '', ob_get_clean(), 'not for people who don\'t manage the plugin' );
		Functions\when( 'current_user_can' )->justReturn( true );
		$this->assertFalse( Overlap::wordfence(), 'no firewall or scan to overlap with' );
		ob_start();
		Overlap::login_note();
		$this->assertStringContainsString( 'You only need one of the two', ob_get_clean() );
	}
}
