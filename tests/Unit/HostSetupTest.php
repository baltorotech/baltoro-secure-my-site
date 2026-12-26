<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\ConfigWriter;
use SWPH\Firewall\Early;
use SWPH\Host\Setup;
use SWPH\Settings;
use SWPH\Tests\TestCase;

/**
 * The one-step setup for web hosts.
 */
class HostSetupTest extends TestCase {

	const DEFAULTS = array(
		'firewall_mode'       => 'off',
		'xmlrpc_mode'         => 'on',
		'hide_rest_users'     => false,
		'block_author_scans'  => false,
		'disable_pingbacks'   => false,
		'disable_file_editor' => false,
		'header_nosniff'      => false,
		'header_referrer'     => false,
		'header_powered_by'   => false,
		'header_frames'       => false,
		'malware_schedule'    => 'off',
		'twofa_roles'         => array( 'administrator' ),
		'login_max_attempts'  => 5,
	);

	/** @var array<string,mixed> */
	private $options = array();

	/** @var callable|null Gives the HTTP code of a page. */
	private $code = null;

	/** @var string */
	private $server = '';

	/** @var string[] User meta keys someone has. */
	private $enrolled = array();

	protected function set_up() {
		parent::set_up();
		Settings::flush();
		ConfigWriter::use_server( '' );
		$this->options = array( Settings::OPTION => array( 'firewall_mode' => 'on' ) );
		$this->code    = null;
		$this->server  = '';
		$this->enrolled = array();
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'get_option' )->alias( function ( $name, $default = false ) { return array_key_exists( $name, $this->options ) ? $this->options[ $name ] : $default; } );
		Functions\when( 'get_site_option' )->alias( function ( $name, $default = false ) { return array_key_exists( $name, $this->options ) ? $this->options[ $name ] : $default; } );
		Functions\when( 'update_option' )->alias( function ( $name, $value ) { $this->options[ $name ] = $value; return true; } );
		Functions\when( 'delete_option' )->alias( function ( $name ) { unset( $this->options[ $name ] ); return true; } );
		Functions\when( 'wp_schedule_single_event' )->justReturn( true );
		Functions\when( 'wp_clear_scheduled_hook' )->justReturn( 0 );
		Functions\when( 'wp_cache_delete' )->justReturn( true );
		Functions\when( 'get_users' )->alias( function ( $args ) { return in_array( $args['meta_key'], $this->enrolled, true ) ? array( 1 ) : array(); } );
		Functions\when( '__' )->returnArg();
		Functions\when( 'apply_filters' )->alias( static function ( $hook, $value ) { return 'swph_setting_defaults' === $hook ? self::DEFAULTS : $value; } );
		Functions\when( 'home_url' )->alias( static function ( $path = '' ) { return 'https://example.com' . $path; } );
		Functions\when( 'site_url' )->justReturn( 'https://example.com' );
		Functions\when( 'untrailingslashit' )->alias( static function ( $p ) { return rtrim( $p, '/' ); } );
		Functions\when( 'wp_login_url' )->justReturn( 'https://example.com/wp-login.php' );
		Functions\when( 'rest_url' )->justReturn( 'https://example.com/wp-json/' );
		Functions\when( 'add_query_arg' )->alias( static function ( $key, $value, $url ) { return $url . '?' . $key . '=' . $value; } );
		Functions\when( 'wp_generate_password' )->alias( static function ( $length ) { return str_repeat( 'a', $length ); } );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'sanitize_key' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( 'wp_remote_get' )->alias(
			function ( $url ) {
				$code = $this->code ? ( $this->code )( $url ) : 200;
				return 0 === $code ? new \WP_Error( 'http', 'no answer' ) : array( 'code' => $code );
			}
		);
		Functions\when( 'wp_remote_retrieve_response_code' )->alias( static function ( $r ) { return $r['code']; } );
		Functions\when( 'wp_remote_retrieve_header' )->alias(
			function ( $r, $name ) {
				if ( 'server' === $name ) {
					return $this->server;
				}
				return Early::PASS_HEADER === $name ? Early::check_reply( str_repeat( 'a', 32 ), false ) : '';
			}
		);
	}

	protected function tear_down() {
		Settings::flush();
		ConfigWriter::use_server( '' );
		parent::tear_down();
	}

	public function test_sets_up_a_new_site_and_sends_nothing_elsewhere() {
		$asked = array();
		$this->code = static function ( $url ) use ( &$asked ) { $asked[] = parse_url( $url, PHP_URL_HOST ); return 200; };
		$result = Setup::run();
		$this->assertSame( 'waiting', $result['status'] );
		$this->assertSame( array( 'files' ), $result['waiting'], 'No Server header, so no .htaccess rules.' );
		$this->assertContains( 'firewall', $result['applied'] );
		$this->assertSame( 'on', Settings::get( 'firewall_mode' ) );
		$this->assertSame( 'limited', Settings::get( 'xmlrpc_mode' ) );
		$this->assertSame( 'weekly', Settings::get( 'malware_schedule' ) );
		$this->assertSame( array( 'example.com' ), array_values( array_unique( $asked ) ) );
	}

	public function test_two_factor_is_compulsory_only_when_asked() {
		Setup::run();
		$this->assertSame( array(), Settings::get( 'twofa_roles' ) );
		$this->options = array( Settings::OPTION => array( 'firewall_mode' => 'on' ) );
		Settings::flush();
		Setup::run( array( 'require_2fa' => true ) );
		$this->assertSame( array( 'administrator' ), Settings::get( 'twofa_roles' ) );
	}

	public function test_a_dry_run_changes_nothing() {
		$before = $this->options;
		$this->assertSame( 'planned', Setup::run( array( 'dry_run' => true ) )['status'] );
		$this->assertSame( $before, $this->options );
	}

	/** @dataProvider left_alone */
	public function test_leaves_a_site_alone( array $options, string $why ) {
		$this->options = array_merge( $this->options, $options );
		Settings::flush();
		$before = $this->options;
		$result = Setup::run();
		$this->assertSame( array( 'skipped', $why ), array( $result['status'], $result['reason'] ) );
		$this->assertSame( $before, $this->options );
	}

	public function left_alone(): array {
		return array(
			'changed setting'   => array( array( Settings::OPTION => array( 'firewall_mode' => 'on', 'login_max_attempts' => 3 ) ), 'in_use' ),
			'watch-only'        => array( array( Settings::OPTION => array( 'firewall_mode' => 'log' ) ), 'in_use' ),
			'firewall off'      => array( array( Settings::OPTION => array( 'firewall_mode' => 'off' ) ), 'in_use' ),
			'finished setup'    => array( array( 'swph_setup_done' => 1 ), 'in_use' ),
			'answered Connect'  => array( array( 'swph_connect_asked' => array( 'how' => 'skip' ) ), 'in_use' ),
			'another firewall'  => array( array( 'active_plugins' => array( 'wordfence/wordfence.php' ) ), 'other_security_plugin' ),
		);
	}

	public function test_a_multisite_network_is_left_alone() {
		Functions\when( 'is_multisite' )->justReturn( true );
		$this->assertSame( 'multisite', Setup::run()['reason'] );
	}

	public function test_a_site_that_is_already_broken_is_not_touched() {
		$this->code = static function () { return 500; };
		$before     = $this->options;
		$this->assertSame( 'site_not_working', Setup::run()['reason'] );
		$this->assertSame( $before, $this->options );
	}

	public function test_a_site_that_breaks_is_put_back() {
		$this->code = function () { return empty( $this->options[ Settings::OPTION ]['header_frames'] ) ? 200 : 500; };
		$result     = Setup::run();
		$this->assertSame( array( 'undone', 'site_got_worse' ), array( $result['status'], $result['reason'] ) );
		$this->assertFalse( Settings::get( 'header_frames' ) );
		$this->assertSame( 'on', Settings::get( 'xmlrpc_mode' ) );
		$this->assertArrayNotHasKey( Setup::OPTION, $this->options );
	}

	public function test_the_firewall_only_watches_until_the_domain_points_here() {
		$this->code = static function () { return 0; };
		$this->assertContains( 'firewall', Setup::run()['waiting'] );
		$this->assertSame( 'log', Settings::get( 'firewall_mode' ) );
		$this->code = null;
		$this->assertSame( array( 'firewall' ), Setup::run()['applied'], 'A second run finishes only what waited.' );
		$this->assertSame( 'on', Settings::get( 'firewall_mode' ) );
	}

	public function test_a_second_run_respects_an_owner_who_chose_to_only_watch() {
		$this->code = static function () { return 0; };
		Setup::run();
		\SWPH\Firewall\SelfCheck::clear();
		$this->code = null;
		$this->assertSame( 'owner_uses_it', Setup::run()['reason'] );
		$this->assertSame( 'log', Settings::get( 'firewall_mode' ) );
	}

	public function test_a_second_run_stops_once_the_owner_uses_the_plugin() {
		Setup::run();
		$this->options['swph_setup_done'] = 1;
		Settings::set( 'xmlrpc_mode', 'off' );
		$before = $this->options;
		$this->code = function () { static $n = 0; return $n++ ? 500 : 200; };
		$result = Setup::run( array( 'server' => 'apache' ) );
		$this->assertSame( array( 'skipped', 'owner_uses_it' ), array( $result['status'], $result['reason'] ) );
		$this->assertSame( $before, $this->options );
	}

	public function test_a_second_run_finishes_settings_a_cut_off_run_left() {
		Setup::run();
		$this->options[ Setup::OPTION ]['set'] = false;
		Settings::set( 'header_frames', false );
		Setup::run();
		$this->assertTrue( Settings::get( 'header_frames' ) );
	}

	public function test_a_server_without_htaccess_has_nothing_to_wait_for() {
		$this->assertSame( 'done', Setup::run( array( 'server' => 'none' ) )['status'] );
	}

	public function test_undo_leaves_a_plugin_the_owner_uses_even_without_a_record() {
		$this->options['swph_setup_done'] = 1;
		$this->assertSame( 'owner_uses_it', Setup::undo()['reason'] );
	}

	public function test_undo_puts_everything_back() {
		Setup::run();
		$this->assertSame( 'undone', Setup::undo()['status'] );
		$this->assertSame( array_merge( self::DEFAULTS, array( 'firewall_mode' => 'on' ) ), Settings::all() );
		$this->assertSame( 'not_set_up', Setup::undo()['reason'] );
	}

	public function test_undo_works_after_a_run_that_was_cut_off() {
		Setup::run();
		Settings::set( 'header_frames', false );
		Settings::set( 'malware_schedule', 'off' );
		$this->assertSame( 'undone', Setup::undo()['status'] );
		$this->assertSame( 'on', Settings::get( 'xmlrpc_mode' ) );
	}

	public function test_undo_puts_back_a_firewall_that_was_only_watching() {
		$this->options['swph_firewall_check'] = array( 'state' => 'failed', 'new' => 1 );
		Settings::set( 'firewall_mode', 'log' );
		$this->assertContains( 'firewall', Setup::run()['applied'] );
		Setup::undo();
		$this->assertSame( 'log', Settings::get( 'firewall_mode' ) );
	}

	/** @dataProvider owner_uses_it */
	public function test_undo_leaves_a_site_its_owner_uses( callable $use ) {
		Setup::run();
		$use = \Closure::bind( $use, $this, self::class );
		$use();
		Settings::flush();
		$before = $this->options;
		$this->assertSame( array( 'skipped', 'owner_uses_it' ), array_slice( array_values( Setup::undo() ), 0, 2 ) );
		$this->assertSame( $before, $this->options );
	}

	public function owner_uses_it(): array {
		return array(
			'finished the setup' => array( function () { $this->options['swph_setup_done'] = 1; } ),
			'has an app'         => array( function () { $this->enrolled = array( 'swph_2fa_totp' ); } ),
			'has email codes'    => array( function () { $this->enrolled = array( 'swph_2fa_email_on' ); } ),
			'changed a setting'  => array( function () { Settings::set( 'login_max_attempts', 3 ); } ),
			'chose watch-only'   => array( function () { Settings::set( 'firewall_mode', 'log' ); } ),
		);
	}

	public function test_which_server_reads_htaccess() {
		$this->assertSame( 'apache', Setup::server( 'auto', 'Apache/2.4.58' ) );
		$this->assertSame( 'litespeed', Setup::server( 'auto', 'LiteSpeed' ) );
		$this->assertSame( '', Setup::server( 'auto', 'cloudflare' ) );
		$this->assertSame( 'apache', Setup::server( 'apache', 'cloudflare' ) );
		$this->assertSame( '', Setup::server( 'none', 'Apache' ) );
	}

	public function test_the_script_and_the_plugin_skip_the_same_plugins() {
		$this->markTestSkipped( 'Needs files that are not in this repository.' );
		$script = (string) file_get_contents( SWPH_DIR . 'tools/host/baltoro-host-setup.sh' );
		$this->assertSame( 1, preg_match( "/^OTHERS='([^']+)'$/m", $script, $match ) );
		$this->assertSame( Setup::OTHERS, explode( ' ', $match[1] ) );
	}
}
