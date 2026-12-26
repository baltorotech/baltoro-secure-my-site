<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Firewall\BaseRules;
use SWPH\Firewall\Rule;
use SWPH\Firewall\RuleSet;
use SWPH\Settings;
use SWPH\Tests\TestCase;

/**
 * Built-in rules that watch for a week on each site before they block.
 */
class FirewallWatchTest extends TestCase {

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
		Functions\when( 'get_option' )->alias( function ( $name, $fallback = false ) {
			return $this->options[ $name ] ?? $fallback;
		} );
		Functions\when( 'get_site_option' )->alias( function ( $name, $fallback = false ) {
			return $this->options[ $name ] ?? $fallback;
		} );
		Functions\when( 'update_option' )->alias( function ( $name, $value ) {
			$this->options[ $name ] = $value;
			return true;
		} );
	}

	private function mode( string $mode ): void {
		$this->options[ Settings::OPTION ] = array( 'firewall_mode' => $mode );
		Settings::flush();
	}

	private function rule( string $id ): array {
		return array_column( RuleSet::all(), null, 'id' )[ $id ];
	}

	public function test_a_rule_without_a_start_never_blocks(): void {
		$this->assertTrue( Rule::learning( $this->rule( 'base-wp-admin-role' ), time() ) );
		$this->assertFalse( Rule::learning( $this->rule( 'base-wp-roles' ), time() ) );
	}

	public function test_the_week_starts_when_the_firewall_runs_and_only_once(): void {
		$this->mode( 'off' );
		RuleSet::start_watching();
		$this->assertArrayNotHasKey( RuleSet::WATCH, $this->options );

		$this->mode( 'on' );
		RuleSet::start_watching();
		$this->assertSame( BaseRules::watched(), array_keys( $this->options[ RuleSet::WATCH ] ) );

		$start = time() - 8 * 86400;
		$this->options[ RuleSet::WATCH ]['base-php-object'] = $start;
		RuleSet::start_watching();
		$this->assertSame( $start, $this->options[ RuleSet::WATCH ]['base-php-object'] );
		$this->assertFalse( Rule::learning( $this->rule( 'base-php-object' ), time() ) );
		$this->assertTrue( Rule::learning( $this->rule( 'base-php-form' ), time() ) );
	}
}
