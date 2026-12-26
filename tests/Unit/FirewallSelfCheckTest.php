<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Activator;
use SWPH\Firewall\Early;
use SWPH\Firewall\SelfCheck;
use SWPH\Settings;
use SWPH\Tests\TestCase;

/**
 * New installs start with the firewall on, and the check that the site's own
 * pages get through.
 */
class FirewallSelfCheckTest extends TestCase {

	/** @var array<string,mixed> */
	private $options = array();

	/** @var array<string,mixed> */
	private $network = array();

	/** @var array<int,array<string,mixed>> */
	private $answers = array();

	/** @var string[] */
	private $asked = array();

	protected function set_up() {
		parent::set_up();
		Settings::flush();
		$this->options = array();
		$this->network = array();
		$this->answers = array();
		$this->asked   = array();
		unset( $_SERVER['HTTP_X_SWPH_CHECK'], $_SERVER['SERVER_SOFTWARE'] );
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'get_option' )->alias( function ( $name, $default = false ) { return array_key_exists( $name, $this->options ) ? $this->options[ $name ] : $default; } );
		Functions\when( 'update_option' )->alias( function ( $name, $value ) { $this->options[ $name ] = $value; return true; } );
		Functions\when( 'add_option' )->alias( function ( $name, $value ) { $this->options += array( $name => $value ); return true; } );
		Functions\when( 'delete_option' )->alias( function ( $name ) { unset( $this->options[ $name ] ); return true; } );
		Functions\when( 'get_site_option' )->alias( function ( $name, $default = false ) { return array_key_exists( $name, $this->network ) ? $this->network[ $name ] : $default; } );
		Functions\when( 'update_site_option' )->alias( function ( $name, $value ) { $this->network[ $name ] = $value; return true; } );
		Functions\when( 'wp_next_scheduled' )->justReturn( false );
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Functions\when( 'wp_clear_scheduled_hook' )->justReturn( 0 );
		Functions\when( 'wp_cache_delete' )->justReturn( true );
		Functions\when( 'get_current_network_id' )->justReturn( 1 );
		Functions\when( '__' )->returnArg();
		Functions\when( 'apply_filters' )->alias(
			static function ( $hook, $value ) {
				return 'swph_setting_defaults' === $hook ? array( 'firewall_mode' => 'off', 'firewall_rules_off' => array() ) : $value;
			}
		);
		Functions\when( 'home_url' )->alias( static function ( $path = '' ) { return 'https://example.com' . $path; } );
		Functions\when( 'site_url' )->justReturn( 'https://example.com' );
		Functions\when( 'untrailingslashit' )->alias( static function ( $p ) { return rtrim( $p, '/' ); } );
		Functions\when( 'wp_login_url' )->justReturn( 'https://example.com/wp-login.php' );
		Functions\when( 'rest_url' )->alias( static function ( $path ) { return 'https://example.com/wp-json/' . $path; } );
		Functions\when( 'add_query_arg' )->alias( static function ( $key, $value, $url ) { return $url . '?' . $key . '=' . $value; } );
		Functions\when( 'wp_generate_password' )->alias( static function ( $length ) { return str_repeat( 'a', $length ); } );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'sanitize_key' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( 'wp_remote_get' )->alias(
			function ( $url, $args ) {
				$this->asked[] = $url;
				$answer        = array_shift( $this->answers ) ?? array( 'code' => 200, 'pass' => Early::check_reply( str_repeat( 'a', 32 ), false ) );
				if ( isset( $answer['meanwhile'] ) ) {
					$answer['meanwhile']();
				}
				return isset( $answer['error'] ) ? new \WP_Error( 'http', $answer['error'] ) : $answer;
			}
		);
		Functions\when( 'wp_remote_retrieve_response_code' )->alias( static function ( $r ) { return $r['code']; } );
		Functions\when( 'wp_remote_retrieve_header' )->alias( static function ( $r, $name ) { return Early::BLOCK_HEADER === $name ? ( $r['block'] ?? '' ) : ( $r['pass'] ?? '' ); } );
	}

	protected function tear_down() {
		Settings::flush();
		parent::tear_down();
	}

	private function ours( string $rule ): array {
		return array(
			'code'  => 403,
			'block' => Early::check_reply( str_repeat( 'a', 32 ) ) . ' ' . $rule,
		);
	}

	private function mode(): string {
		return (string) Settings::get( 'firewall_mode' );
	}

	public function test_a_first_activation_stores_the_firewall_as_on(): void {
		Activator::activate();
		$this->assertSame( 'on', $this->options[ Settings::OPTION ]['firewall_mode'] );
		$this->assertSame( 'pending', $this->options[ SelfCheck::OPTION ]['state'] );
	}

	public function test_activation_changes_nothing_on_a_site_that_used_the_plugin(): void {
		$this->options[ Activator::VERSION_OPTION ] = '1.2.0';
		Activator::activate();
		$this->assertArrayNotHasKey( Settings::OPTION, $this->options, 'no saved settings: still off' );
		$this->assertArrayNotHasKey( SelfCheck::OPTION, $this->options );

		$this->options = array( Settings::OPTION => array( 'firewall_mode' => 'log' ) );
		Activator::activate();
		$this->assertSame( 'log', $this->options[ Settings::OPTION ]['firewall_mode'] );
	}

	public function test_all_pages_through_keeps_blocking_on(): void {
		$this->assertTrue( SelfCheck::turn_on() );
		$this->assertCount( 3, $this->asked );
		$this->assertSame( 'on', $this->mode() );
	}

	public function test_our_block_page_switches_to_watch_only(): void {
		$this->answers = array( array( 'code' => 200 ), $this->ours( 'base-traversal' ) );
		$this->assertFalse( SelfCheck::turn_on() );
		$this->assertSame( 'log', $this->mode() );
		$state = $this->options[ SelfCheck::OPTION ];
		$this->assertSame( array( 'blocked', 'login', 'base-traversal' ), array( $state['state'], $state['where'], $state['rule'] ) );
	}

	public function test_blocked_pages_are_not_accepted_by_blocking_anyway(): void {
		$this->answers = array( $this->ours( 'base-traversal' ) );
		$this->assertFalse( SelfCheck::turn_on( true ) );
		$this->assertSame( 'log', $this->mode() );
	}

	public function test_answers_after_the_firewall_let_the_request_through_pass(): void {
		$pass          = Early::check_reply( str_repeat( 'a', 32 ), false );
		$this->answers = array( array( 'code' => 403, 'pass' => $pass ), array( 'code' => 302, 'pass' => $pass ), array( 'code' => 401, 'pass' => $pass ) );
		$this->assertTrue( SelfCheck::turn_on() );
		$this->assertSame( 'on', $this->mode() );
	}

	public function test_a_403_or_redirect_the_firewall_never_saw_is_no_pass_and_no_block(): void {
		foreach ( array( array( 'code' => 403 ), array( 'code' => 301 ), array( 'code' => 403, 'block' => str_repeat( '0', 64 ) . ' base-traversal' ) ) as $answer ) {
			$this->answers = array( $answer, $answer );
			$this->assertFalse( SelfCheck::turn_on() );
			$this->assertSame( 'failed', $this->options[ SelfCheck::OPTION ]['state'] );
		}
	}

	public function test_one_quick_failure_is_tried_again(): void {
		$this->answers = array( array( 'code' => 503 ) );
		$this->assertTrue( SelfCheck::turn_on() );
		$this->assertCount( 4, $this->asked );
	}

	public function test_settings_saved_during_the_check_are_kept(): void {
		$save = function () {
			// Another request: the owner saves other settings and picks "off".
			$this->options[ Settings::OPTION ]  = array( 'firewall_mode' => 'off', 'firewall_rules_off' => array( 'base-traversal' ) );
			$this->options[ SelfCheck::OPTION ] = array();
		};
		$this->answers = array( array( 'error' => 'timed out', 'meanwhile' => $save ), array( 'error' => 'timed out' ) );
		SelfCheck::turn_on();
		$this->assertSame( array( 'firewall_mode' => 'off', 'firewall_rules_off' => array( 'base-traversal' ) ), $this->options[ Settings::OPTION ] );
		$this->assertSame( array(), $this->options[ SelfCheck::OPTION ] );

		// The owner saves something else only: kept, and the check still counts.
		$save          = function () {
			$this->options[ Settings::OPTION ]['firewall_rules_off'] = array( 'base-wrappers' );
		};
		$this->answers = array( array( 'error' => 'timed out', 'meanwhile' => $save ), array( 'error' => 'timed out' ) );
		$this->assertFalse( SelfCheck::turn_on() );
		$this->assertSame( array( 'firewall_mode' => 'log', 'firewall_rules_off' => array( 'base-wrappers' ) ), $this->options[ Settings::OPTION ] );
	}

	public function test_a_check_that_was_cut_off_is_finished_later(): void {
		$this->answers = array( array( 'code' => 200, 'meanwhile' => static function () { throw new \RuntimeException( 'killed' ); } ) );
		try {
			SelfCheck::turn_on();
		} catch ( \RuntimeException $e ) {
			$this->assertSame( 'pending', $this->options[ SelfCheck::OPTION ]['state'] );
		}
		SelfCheck::run_pending();
		$this->assertCount( 1, $this->asked, 'not while it may still be running' );
		$this->options[ SelfCheck::OPTION ]['tried'] -= SelfCheck::RETRY + 1;
		$this->answers = array( $this->ours( 'base-traversal' ) );
		SelfCheck::run_pending();
		$this->assertSame( 'log', $this->mode() );
	}

	public function test_a_check_that_cannot_run_switches_to_watch_only_unless_accepted(): void {
		foreach ( array( array( 'error' => 'timed out' ), array( 'code' => 502 ) ) as $answer ) {
			$this->answers = array( $answer, $answer );
			$this->assertFalse( SelfCheck::turn_on() );
			$this->assertSame( 'log', $this->mode() );
			$this->assertSame( 'failed', $this->options[ SelfCheck::OPTION ]['state'] );

			$this->answers = array_fill( 0, 2, $answer );
			$this->assertTrue( SelfCheck::turn_on( true ) );
			$this->assertSame( 'on', $this->mode() );
			$this->assertSame( 'accepted', $this->options[ SelfCheck::OPTION ]['state'] );
		}
	}

	public function test_the_waiting_check_runs_once_and_respects_a_later_choice(): void {
		Activator::activate();
		$this->answers = array_fill( 0, 2, array( 'error' => 'timed out' ) );
		SelfCheck::run_pending();
		$this->assertSame( 'log', $this->mode() );
		$this->assertSame( 1, $this->options[ SelfCheck::OPTION ]['new'], 'still known as a new install' );
		SelfCheck::run_pending();
		$this->assertCount( 2, $this->asked );

		// The owner switched it off before the check ran.
		$this->options = array(
			Settings::OPTION  => array( 'firewall_mode' => 'off' ),
			SelfCheck::OPTION => array( 'new' => 1, 'state' => 'pending' ),
		);
		Settings::flush();
		SelfCheck::run_pending();
		$this->assertCount( 2, $this->asked );
		$this->assertSame( 'off', $this->mode() );
	}

	public function test_a_reset_restores_the_firewall_only_where_it_started_on(): void {
		$this->assertSame( array(), SelfCheck::initial( array() ) );
		$this->options[ SelfCheck::OPTION ] = array( 'new' => 1 );
		$this->assertSame( array( 'firewall_mode' => 'on' ), SelfCheck::initial( array() ) );
	}

	public function test_a_check_that_is_always_cut_off_ends_in_watch_only(): void {
		$cut = static function () { throw new \RuntimeException( 'killed' ); };
		for ( $i = 0; $i < SelfCheck::TRIES; $i++ ) {
			$this->answers = array( array( 'code' => 200, 'meanwhile' => $cut ) );
			try {
				0 === $i ? SelfCheck::turn_on() : SelfCheck::run_pending();
				$this->fail( 'not cut off' );
			} catch ( \RuntimeException $e ) {
				$this->options[ SelfCheck::OPTION ]['tried'] -= SelfCheck::RETRY + 1;
			}
		}
		$this->assertSame( 'on', $this->mode() );
		SelfCheck::run_pending();
		$this->assertCount( SelfCheck::TRIES, $this->asked );
		$this->assertSame( 'log', $this->mode() );
		$this->assertSame( 'failed', $this->options[ SelfCheck::OPTION ]['state'] );
	}

	public function test_a_login_page_the_firewall_never_saw_is_no_pass(): void {
		$plain         = array( 'code' => 200 );
		$this->answers = array( $plain, $plain, $plain );
		$this->assertFalse( SelfCheck::turn_on() );
		$this->assertSame( 'login', $this->options[ SelfCheck::OPTION ]['where'] );
	}

	public function test_an_old_mode_written_back_after_a_failed_check_is_checked_again(): void {
		Functions\when( 'wp_doing_ajax' )->justReturn( false );
		Functions\when( 'current_user_can' )->justReturn( true );
		$this->options = array(
			Settings::OPTION  => array( 'firewall_mode' => 'on' ),
			SelfCheck::OPTION => array( 'state' => 'blocked' ),
		);
		$this->answers = array( $this->ours( 'base-traversal' ) );
		SelfCheck::admin_init();
		$this->assertSame( 'log', $this->mode() );
	}

	public function test_check_tokens_must_be_well_formed(): void {
		$this->assertSame( '', Early::check_token() );
		$_SERVER['HTTP_X_SWPH_CHECK'] = str_repeat( 'a', 31 ) . "\n";
		$this->assertSame( '', Early::check_token() );
		$_SERVER['HTTP_X_SWPH_CHECK'] = str_repeat( 'a', 32 );
		$this->assertSame( str_repeat( 'a', 32 ), Early::check_token() );
	}

	public function test_a_network_counts_as_new_only_if_no_site_used_the_plugin(): void {
		Functions\when( 'is_multisite' )->justReturn( true );
		Functions\when( 'get_sites' )->justReturn( array( 1, 2 ) );
		Functions\when( 'restore_current_blog' )->justReturn( true );
		$site = 1;
		Functions\when( 'switch_to_blog' )->alias( static function ( $id ) use ( &$site ) { $site = $id; } );
		$used = array( 2 );
		Functions\when( 'get_option' )->alias( static function ( $name, $default = false ) use ( &$site, &$used ) { return Activator::VERSION_OPTION === $name && in_array( $site, $used, true ) ? '1.0.0' : $default; } );
		Activator::activate( true );
		$this->assertArrayNotHasKey( Settings::OPTION, $this->network );

		$used = array();
		Activator::activate( true );
		$this->assertSame( 'on', $this->network[ Settings::OPTION ]['firewall_mode'] );
	}
}
