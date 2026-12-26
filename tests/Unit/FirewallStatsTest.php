<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Firewall\Log;
use SWPH\Firewall\Stats;
use SWPH\Pro\Admin\WidgetNote;
use SWPH\Settings;
use SWPH\Tests\TestCase;

/**
 * The firewall's week, as the dashboard widget shows it.
 */
class FirewallStatsTest extends TestCase {

	/**
	 * Options, by name.
	 *
	 * @var array<string,mixed>
	 */
	private $options = array();

	protected function set_up() {
		parent::set_up();
		Settings::flush();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'wp_using_ext_object_cache' )->justReturn( false );
		Functions\when( 'get_option' )->alias( function ( $name, $fallback = false ) {
			return $this->options[ $name ] ?? $fallback;
		} );
		Functions\when( 'update_option' )->alias( function ( $name, $value ) {
			$this->options[ $name ] = $value;
			return true;
		} );
	}

	private function block( string $rule, string $ip, int $now ): void {
		Log::add( array( 'rule' => $rule, 'target' => 'query', 'name' => 'id' ), array( 'method' => 'GET', 'path' => '/' ), $ip, true, $now );
	}

	public function test_blocks_are_counted_by_rule_and_ip_for_the_day(): void {
		$now = gmmktime( 12, 0, 0, 12, 22, 2026 );
		$this->block( 'base-sqli-union', '1.2.3.4', $now );
		$this->block( 'base-sqli-union', '1.2.3.4', $now + 1 );
		$this->block( 'fw-2026-0001', '5.6.7.8', $now + 2 );
		Log::add( array( 'rule' => 'base-xss-tags', 'target' => 'query', 'name' => 'q' ), array( 'method' => 'GET', 'path' => '/' ), '9.9.9.9', false, $now + 3 );

		$log = Log::get();
		$this->assertSame( array( '2026-12-22' => 3 ), $log['days'] );
		$this->assertSame( array( 'base-sqli-union' => 2, 'fw-2026-0001' => 1 ), $log['rules']['2026-12-22'] );
		$this->assertSame( array( '1.2.3.4' => 2, '5.6.7.8' => 1 ), $log['ips']['2026-12-22'], 'only blocked requests count' );
	}

	public function test_details_older_than_a_week_are_dropped(): void {
		$now = gmmktime( 12, 0, 0, 12, 22, 2026 );
		$this->block( 'base-sqli-union', '1.2.3.4', $now - 8 * 86400 );
		$this->block( 'base-sqli-union', '1.2.3.4', $now );
		$log = Log::get();
		$this->assertSame( array( '2026-12-22' ), array_keys( $log['rules'] ) );
		$this->assertSame( array( '2026-12-22' ), array_keys( $log['ips'] ) );
		$this->assertCount( 2, $log['days'], 'day totals keep 30 days' );
	}

	public function test_a_full_day_keeps_the_steady_attacker_and_never_overcounts(): void {
		$counts = array();
		for ( $i = 0; $i < 5; $i++ ) {
			$counts = Log::bump( $counts, 'steady', 3 );
		}
		foreach ( range( 1, 10 ) as $i ) {
			$counts = Log::bump( $counts, "once$i", 3 );
		}
		$this->assertCount( 3, $counts );
		$this->assertSame( 5, $counts['steady'] );
		$this->assertSame( array( 'steady' => 5, 'once9' => 1, 'once10' => 1 ), $counts, 'newcomers start at one' );

		$full = array( 'a' => 2, 'b' => 3 );
		$this->assertSame( $full, Log::bump( $full, 'c', 2 ), 'no one-off to replace: not counted' );
	}

	public function test_lockouts_stop_counting_after_thirty_a_minute(): void {
		for ( $i = 0; $i < 40; $i++ ) {
			Log::lockout();
		}
		$minute = (int) array_key_first( Log::get()['lock_minute'] );
		$this->assertLessThanOrEqual( 30, Log::get()['lock_minute'][ $minute ] );
		$this->assertLessThan( 40, array_sum( Log::get()['locks'] ) );
	}

	public function test_lockouts_are_counted_per_day(): void {
		Log::lockout();
		Log::lockout();
		$this->assertSame( array( gmdate( 'Y-m-d' ) => 2 ), Log::get()['locks'] );
	}

	public function test_rules_fall_into_kinds_of_attack(): void {
		$this->assertSame( 'sql', Stats::group_of( 'base-sqli-tautology' ) );
		$this->assertSame( 'files', Stats::group_of( 'base-config-path' ) );
		$this->assertSame( 'takeover', Stats::group_of( 'base-wp-admin-role' ) );
		$this->assertSame( 'code', Stats::group_of( 'base-php-object' ) );
		$this->assertSame( 'known', Stats::group_of( 'fw-2026-0003' ) );
		$this->assertSame( 'tools', Stats::group_of( 'base-scanners' ) );
	}

	public function test_the_week_sums_seven_days_and_sorts_largest_first(): void {
		$now = gmmktime( 12, 0, 0, 12, 22, 2026 );
		$log = array(
			'days'  => array( '2026-12-14' => 50, '2026-12-16' => 4, '2026-12-22' => 6 ),
			'rules' => array(
				'2026-12-16' => array( 'base-xss-tags' => 1, 'base-sqli-union' => 3 ),
				'2026-12-22' => array( 'base-sqli-form' => 2, 'base-xss-body' => 4 ),
			),
			'ips'   => array( '2026-12-16' => array( '1.1.1.1' => 4 ), '2026-12-22' => array( '2.2.2.2' => 6 ) ),
			'locks' => array( '2026-12-14' => 9, '2026-12-22' => 1 ),
		);
		$week = Stats::week( $log, $now );
		$this->assertSame( 10, $week['total'], 'the 14th is eight days back' );
		$this->assertCount( 7, $week['days'] );
		$this->assertSame( '2026-12-22', array_key_last( $week['days'] ) );
		$this->assertSame( array( 'sql' => 5, 'xss' => 5 ), $week['groups'] );
		$this->assertSame( array( '2.2.2.2' => 6, '1.1.1.1' => 4 ), $week['ips'] );
		$this->assertSame( 1, $week['locks'] );
	}

	public function test_pro_counts_only_its_own_rules(): void {
		$this->markTestSkipped( 'Needs files that are not in this repository.' );
		require_once dirname( __DIR__, 2 ) . '/pro/src/Admin/WidgetNote.php';
		$this->assertSame( 7, WidgetNote::from_rules( array( 'p1' => 5, 'p2' => 2, 'base-sqli-union' => 40 ), array( 'p1', 'p2', 'p3' ) ) );
	}
}
