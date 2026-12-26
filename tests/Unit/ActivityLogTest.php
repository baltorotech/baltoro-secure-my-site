<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Actions;
use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use SWPH\Admin\ActivityPage;
use SWPH\Log\Events;
use SWPH\Log\LegacyPro;
use SWPH\Log\Recorder;
use SWPH\Log\Store;
use SWPH\Tests\TestCase;

/**
 * The activity log's pure parts: labels, lanes, retention, filters, CSV cells
 * and living next to Pro 1.0.
 */
class ActivityLogTest extends TestCase {

	/**
	 * Stored longer history.
	 *
	 * @var mixed
	 */
	private $held = false;

	protected function set_up() {
		parent::set_up();
		$this->held = false;
		Functions\stubTranslationFunctions();
		Functions\when( 'get_site_option' )->alias(
			function () {
				return $this->held;
			}
		);
		Functions\when( 'update_site_option' )->alias(
			function ( $name, $value ) {
				$this->held = $value;
				return true;
			}
		);
	}

	public function test_every_recorded_event_has_a_label_and_a_known_group() {
		$source = file_get_contents( dirname( __DIR__, 2 ) . '/src/Log/Recorder.php' ) . file_get_contents( dirname( __DIR__, 2 ) . '/src/Admin/ActivityPage.php' ) . file_get_contents( dirname( __DIR__, 2 ) . '/src/Log/Upkeep.php' );
		preg_match_all( "/'((?:login|2fa|user|approval|plugin|theme|core|settings|config|log)\.[a-z_]+)'/", $source, $m );
		$this->assertContains( 'log.exported', $m[1] );
		$labels = Events::labels();
		foreach ( array_unique( $m[1] ) as $event ) {
			$this->assertArrayHasKey( $event, $labels, $event );
		}
		foreach ( array_keys( $labels ) as $event ) {
			$this->assertArrayHasKey( strtok( $event, '.' ), Events::groups(), $event );
		}
	}

	/**
	 * @dataProvider lanes
	 */
	public function test_what_outsiders_can_repeat_never_shares_a_limit_with_evidence( $lane, $row ) {
		$this->assertSame( $lane, Events::lane( $row ) );
		$this->assertArrayHasKey( $lane, Store::LANES );
	}

	public static function lanes() {
		$own = array(
			'user_id'     => 7,
			'object_type' => 'user',
			'object_id'   => '7',
			'severity'    => 'warning',
		);
		return array(
			array( 'noise', array( 'event' => 'login.failed', 'severity' => 'warning' ) ),
			array( 'noise', array( 'event' => 'login.lockout', 'severity' => 'warning' ) ),
			array( 'account', array( 'event' => 'user.created', 'severity' => 'info', 'user_id' => 0 ) ),
			array( 'main', array( 'event' => 'user.created', 'severity' => 'info', 'user_id' => 1 ) ),
			array( 'critical', array( 'event' => 'user.created', 'severity' => 'critical', 'user_id' => 0 ) ),
			array( 'account', array( 'event' => 'login.success', 'severity' => 'info' ) ),
			array( 'main', array( 'event' => 'login.success', 'severity' => 'info', 'privileged' => true ) ),
			array( 'noise', array( 'event' => 'login.failed', 'severity' => 'warning', 'privileged' => true ) ),
			array( 'account', $own + array( 'event' => '2fa.changed' ) ),
			array( 'main', array( 'event' => '2fa.changed', 'user_id' => 1 ) + $own ),
			array( 'account', $own + array( 'event' => 'user.password_changed' ) ),
			array( 'main', array( 'event' => 'user.password_changed', 'user_id' => 1 ) + $own ),
			array( 'main', array( 'event' => 'plugin.installed', 'severity' => 'warning' ) ),
			array( 'critical', array( 'event' => 'login.device_replay', 'severity' => 'critical' ) ),
		);
	}

	public function test_history_is_30_days_and_filters_stay_between_30_and_730() {
		$this->assertSame( 30, Store::retention_days() );
		Filters\expectApplied( 'swph_log_retention_days' )->andReturn( 5, 9999 );
		$this->assertSame( 30, Store::retention_days() );
		$this->assertSame( 730, Store::retention_days() );
	}

	public function test_a_longer_history_outlives_pro_by_90_days() {
		$this->held = array(
			'days' => 365,
			'seen' => time() - 89 * DAY_IN_SECONDS,
		);
		$this->assertSame( 365, Store::retention_days() );
		$this->assertGreaterThan( time(), Store::shortens_at() );

		$this->held['seen'] = time() - 91 * DAY_IN_SECONDS;
		$this->assertSame( 30, Store::retention_days() );
		$this->assertSame( 0, Store::shortens_at() );
	}

	public function test_a_site_without_pro_does_not_refresh_or_shorten_the_note() {
		$note       = array(
			'days' => 365,
			'seen' => time() - 5 * DAY_IN_SECONDS,
		);
		$this->held = $note;
		Store::note_history();
		$this->assertSame( $note, $this->held );

		Filters\expectApplied( 'swph_log_retention_days' )->andReturn( 365 );
		Store::note_history();
		$this->assertEqualsWithDelta( time(), $this->held['seen'], 2 );
	}

	public function test_pros_copy_of_the_log_steps_aside_but_its_year_and_alerts_stay() {
		$pro = array( 'SWPH\Pro\Admin\ProPage', 'SWPH\Pro\Log\Upkeep', LegacyPro::RECORDER, 'SWPH\Pro\Admin\ActivityPage', 'SWPH\Pro\Alerts\Dispatcher' );
		$this->assertSame(
			array( Recorder::class, 'SWPH\Pro\Admin\ProPage', 'SWPH\Pro\Alerts\Dispatcher' ),
			array_values( LegacyPro::take_over( array_merge( array( Recorder::class ), $pro ) ) )
		);
		$this->assertNotFalse( has_filter( 'swph_log_retention_days', array( LegacyPro::class, 'days' ) ) );
		$this->assertSame( 365, LegacyPro::days( 30 ) );
		Actions\expectDone( 'bsmsp_event' )->once()->with( array( 'event' => 'x' ) );
		LegacyPro::pass_on( array( 'event' => 'x' ) );
	}

	public function test_without_a_licence_nothing_asks_for_a_longer_history() {
		LegacyPro::take_over( array( 'SWPH\Pro\Log\Upkeep' ) );
		$this->assertFalse( has_filter( 'swph_log_retention_days', array( LegacyPro::class, 'days' ) ) );
		$this->assertTrue( LegacyPro::is_file( 'baltoro-secure-my-site-pro/baltoro-secure-my-site-pro.php' ) );
		$this->assertFalse( LegacyPro::is_file( 'baltoro-secure-my-site/baltoro-secure-my-site.php' ) );
	}

	public function test_csv_cells_that_start_a_formula_are_quoted() {
		foreach ( array( '=cmd|calc', '+1', '-2+3', '@SUM(A1)', "\tx", "\nx", '  =cmd' ) as $bad ) {
			$this->assertSame( "'" . $bad, ActivityPage::csv_cell( $bad ), $bad );
		}
		foreach ( array( '', 'owner', '127.0.0.1', 'a=b' ) as $fine ) {
			$this->assertSame( $fine, ActivityPage::csv_cell( $fine ), $fine );
		}
	}

	public function test_only_dropping_the_log_is_refused_while_pro_is_deleted() {
		$had             = $GLOBALS['wpdb'] ?? null;
		$GLOBALS['wpdb'] = (object) array( 'base_prefix' => 'wp_' );
		$this->assertSame( 'SELECT 1', Store::refuse_drop( 'DROP TABLE IF EXISTS wp_swph_events' ) );
		$this->assertSame( 'SELECT 1', Store::refuse_drop( " drop table\n`wp_other`, `wp_swph_events`" ) );
		foreach ( array( 'DROP TABLE IF EXISTS wp_swph_events_old', 'DROP TABLE wp_other', "INSERT INTO x VALUES ('DROP TABLE wp_swph_events')", 'DELETE FROM wp_swph_events WHERE id < 5' ) as $sql ) {
			$this->assertSame( $sql, Store::refuse_drop( $sql ) );
		}
		$GLOBALS['wpdb'] = $had;
	}
}
