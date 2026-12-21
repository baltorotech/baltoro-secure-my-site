<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\ConfigWriter;
use SWPH\Firewall\BaseRules;
use SWPH\Firewall\Early;
use SWPH\Firewall\Extended;
use SWPH\Firewall\Snapshot;
use SWPH\Request;
use SWPH\Tests\TestCase;

/**
 * Extended protection: the check that runs before WordPress, its data file,
 * its queue, and the files the installer writes.
 */
class FirewallEarlyTest extends TestCase {

	/** @var string */
	private $dir = '';

	protected function set_up() {
		parent::set_up();
		if ( ! defined( 'SWPH_FIREWALL_EARLY_TEST' ) ) {
			define( 'SWPH_FIREWALL_EARLY_TEST', true );
		}
		if ( ! defined( 'WP_CONTENT_DIR' ) ) {
			define( 'WP_CONTENT_DIR', ABSPATH . 'wp-content' );
		}
		$this->dir = sys_get_temp_dir() . '/swph-early-' . uniqid( '', true );
		mkdir( $this->dir );
		Functions\when( 'wp_delete_file' )->alias(
			static function ( $file ) {
				if ( is_file( $file ) ) {
					unlink( $file );
				}
			}
		);
	}

	protected function tear_down() {
		foreach ( (array) glob( $this->dir . '/{,.}*', GLOB_BRACE ) as $file ) {
			if ( is_file( $file ) ) {
				unlink( $file );
			}
		}
		rmdir( $this->dir );
		parent::tear_down();
	}

	private function config( array $over = array() ): array {
		return $over + array(
			'v'         => Early::VERSION,
			'mode'      => 'on',
			'ip_header' => '',
			'trusted'   => array(),
			'allow'     => array(),
			'rules'     => BaseRules::compiled(),
			'probe'     => 'secret',
		);
	}

	private function write( array $config ): string {
		$path = $this->dir . '/config.php';
		file_put_contents( $path, Early::GUARD . json_encode( $config ) );
		return $path;
	}

	private function request( array $get = array(), array $cookies = array(), array $server = array() ): array {
		return Snapshot::build( $server + array( 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/' ), $get, array(), $cookies, '' );
	}

	public function test_data_file_round_trips_through_json(): void {
		$read = Early::read( $this->write( $this->config() ) );
		$this->assertSame( 'on', $read['mode'] );
		$this->assertEquals( BaseRules::compiled(), $read['rules'] );
	}

	public function test_bad_data_files_are_ignored(): void {
		$this->assertNull( Early::read( $this->dir . '/missing.php' ) );
		file_put_contents( $this->dir . '/a.php', json_encode( $this->config() ) );
		$this->assertNull( Early::read( $this->dir . '/a.php' ), 'no guard line' );
		file_put_contents( $this->dir . '/b.php', Early::GUARD . '{"v":1,"mode":"maybe"}' );
		$this->assertNull( Early::read( $this->dir . '/b.php' ) );
		file_put_contents( $this->dir . '/c.php', Early::GUARD . '{"v":99,"mode":"on"}' );
		$this->assertNull( Early::read( $this->dir . '/c.php' ) );
		file_put_contents( $this->dir . '/d.php', Early::GUARD . 'not json' );
		$this->assertNull( Early::read( $this->dir . '/d.php' ) );
	}

	public function test_attacks_from_visitors_are_blocked_and_queued(): void {
		$attack = $this->request( array( 'id' => '1 union select user_pass from wp_users' ) );
		$this->assertSame( 'blocked', Early::check( $this->config(), $attack, $this->dir, 1800000000 ) );
		$this->assertSame( 'allowed', Early::check( $this->config(), $this->request( array( 's' => 'pizza' ) ), $this->dir, 1800000000 ) );
		$queued = Early::drain( $this->dir );
		$this->assertCount( 1, $queued );
		$this->assertSame( 'base-sqli-union', $queued[0]['rule'] );
		$this->assertSame( 1, $queued[0]['b'] );
		$this->assertSame( array(), Early::drain( $this->dir ), 'drained once' );
	}

	public function test_watch_mode_only_logs(): void {
		$attack = $this->request( array( 'id' => '1 union select user_pass from wp_users' ) );
		$this->assertSame( 'logged', Early::check( $this->config( array( 'mode' => 'log' ) ), $attack, $this->dir, 1800000000 ) );
		$this->assertSame( 0, Early::drain( $this->dir )[0]['b'] );
	}

	public function test_logged_in_and_api_requests_are_left_to_wordpress(): void {
		$attack = array( 'id' => '1 union select user_pass from wp_users' );
		$entry  = $this->config( array( 'entry' => true ) );
		$this->assertSame( 'skipped', Early::check( $entry, $this->request( $attack, array( 'wordpress_logged_in_abc' => 'x' ) ), $this->dir, 1800000000 ) );
		$this->assertSame( 'skipped', Early::check( $entry, $this->request( $attack, array(), array( 'HTTP_AUTHORIZATION' => 'Basic eA==' ) ), $this->dir, 1800000000 ) );
	}

	public function test_a_fake_login_cookie_does_not_skip_files_outside_wordpress(): void {
		$attack = array( 'id' => '1 union select user_pass from wp_users' );
		$this->assertSame( 'blocked', Early::check( $this->config( array( 'entry' => false ) ), $this->request( $attack, array( 'wordpress_logged_in_abc' => 'x' ) ), $this->dir, 1800000000 ) );
	}

	public function test_entry_points(): void {
		$core = $this->dir . '/wp';
		mkdir( $core . '/wp-admin/network', 0777, true );
		mkdir( $core . '/wp-content/plugins/x', 0777, true );
		foreach ( array( '/index.php', '/wp-login.php', '/wp-admin/post.php', '/wp-admin/network/sites.php', '/wp-content/plugins/x/run.php', '/evil.php' ) as $f ) {
			touch( $core . $f );
		}
		touch( $this->dir . '/index.php' );
		$this->assertTrue( Early::entry( $core . '/index.php', $core, $this->dir ) );
		$this->assertTrue( Early::entry( $core . '/wp-login.php', $core, $this->dir ) );
		$this->assertTrue( Early::entry( $core . '/wp-admin/post.php', $core, $this->dir ) );
		$this->assertTrue( Early::entry( $core . '/wp-admin/network/sites.php', $core, $this->dir ) );
		$this->assertTrue( Early::entry( $this->dir . '/index.php', $core, $this->dir ), 'WordPress in a subfolder' );
		$this->assertFalse( Early::entry( $core . '/wp-content/plugins/x/run.php', $core, $this->dir ) );
		$this->assertFalse( Early::entry( $core . '/evil.php', $core, $this->dir ) );
		foreach ( array( 'install', 'setup-config', 'upgrade', 'load-scripts', 'load-styles' ) as $f ) {
			$this->assertFalse( Early::entry( $core . '/wp-admin/' . $f . '.php', $core, $this->dir ), $f . ' loads no plugins' );
		}
		$this->assertFalse( Early::entry( '', $core, $this->dir ) );
		$this->assertTrue( Early::entry( $core . '/evil.php', '', '' ), 'unknown core: as before' );
		foreach ( array( '/index.php', '/wp-login.php', '/wp-admin/post.php', '/wp-admin/network/sites.php', '/wp-content/plugins/x/run.php', '/evil.php' ) as $f ) {
			unlink( $core . $f );
		}
		foreach ( array( '/wp-admin/network', '/wp-admin', '/wp-content/plugins/x', '/wp-content/plugins', '/wp-content', '' ) as $d ) {
			rmdir( $core . $d );
		}
	}

	public function test_queued_request_text_can_never_form_php(): void {
		$request         = $this->request( array( 'id' => '1 union select user_pass from wp_users' ) );
		$request['path'] = '/<?=system($_GET[0])?>';
		Early::check( $this->config(), $request, $this->dir, 1800000000 );
		$raw = file_get_contents( $this->dir . '/queue.php' );
		$this->assertSame( 0, strpos( $raw, Early::GUARD ) );
		$this->assertSame( 1, substr_count( $raw, '<?' ), 'only the guard line' );
		$this->assertSame( '/<?=system($_GET[0])?>', Early::drain( $this->dir )[0]['path'] );
		// After a drain the file is empty, and the next line gets the guard again.
		Early::check( $this->config(), $request, $this->dir, 1800000001 );
		$this->assertSame( 0, strpos( file_get_contents( $this->dir . '/queue.php' ), Early::GUARD ) );
	}

	public function test_allow_list_and_trusted_proxy(): void {
		$attack = array( 'id' => '1 union select user_pass from wp_users' );
		$_SERVER['REMOTE_ADDR'] = '203.0.113.7';
		$this->assertSame( 'allowed', Early::check( $this->config( array( 'allow' => array( '203.0.113.0/24' ) ) ), $this->request( $attack ), $this->dir, 1800000000 ) );

		$server = array(
			'REMOTE_ADDR'          => '10.0.0.5',
			'HTTP_CF_CONNECTING_IP' => '198.51.100.9',
		);
		$this->assertSame( '198.51.100.9', Early::ip( $server, 'HTTP_CF_CONNECTING_IP', array( '10.0.0.0/8' ) ) );
		$this->assertSame( '10.0.0.5', Early::ip( $server, 'HTTP_CF_CONNECTING_IP', array() ), 'untrusted proxy' );
		$this->assertSame( '10.0.0.5', Early::ip( $server, '', array( '10.0.0.0/8' ) ) );
		unset( $_SERVER['REMOTE_ADDR'] );
	}

	public function test_ip_ranges_match_the_plugin_helper(): void {
		$cases = array(
			array( '192.168.1.20', array( '192.168.1.0/24' ) ),
			array( '192.168.2.20', array( '192.168.1.0/24' ) ),
			array( '10.1.2.3', array( '10.0.0.0/8', 'x' ) ),
			array( '2001:db8::1', array( '2001:db8::/32' ) ),
			array( '2001:db9::1', array( '2001:db8::/32' ) ),
			array( '1.2.3.4', array( '1.2.3.4' ) ),
			array( '1.2.3.4', array( '1.2.3.0/25' ) ),
			array( '1.2.3.200', array( '1.2.3.0/25' ) ),
			array( 'bad', array( '0.0.0.0/0' ) ),
		);
		foreach ( $cases as $case ) {
			$this->assertSame( Request::ip_in( $case[0], $case[1] ), Early::ip_in( $case[0], $case[1] ), $case[0] );
		}
	}

	public function test_queue_is_capped(): void {
		$attack = $this->request( array( 'id' => '1 union select user_pass from wp_users' ) );
		file_put_contents( $this->dir . '/queue.php', Early::GUARD . str_repeat( 'x', Early::QUEUE_MAX ) );
		Early::check( $this->config(), $attack, $this->dir, 1800000000 );
		clearstatcache();
		$this->assertSame( strlen( Early::GUARD ) + Early::QUEUE_MAX, filesize( $this->dir . '/queue.php' ) );
	}

	public function test_bootstrap_parses_and_only_includes_an_existing_file(): void {
		$body = Extended::bootstrap( ABSPATH );
		$this->assertTrue( ConfigWriter::parses( $body ) );
		$this->assertStringContainsString( "is_file( '", $body );
		$this->assertStringContainsString( '\\SWPH\\Firewall\\Early::boot(', $body );
		$this->assertStringNotContainsString( '?' . '>', $body );

		// Under the site folder, paths are relative, so the site can move.
		$here = Extended::bootstrap( dirname( __DIR__, 2 ) );
		$this->assertStringContainsString( "__DIR__ . '/src/Firewall/Early.php'", $here );

		// A missing plugin is a no-op.
		$file = $this->dir . '/boot.php';
		file_put_contents( $file, str_replace( "__DIR__ . '/src/Firewall/Early.php'", "'/nonexistent/Early.php'", $here ) );
		$this->assertSame( 0, $this->run_php( $file ) );
	}

	private function run_php( string $file ): int {
		$out  = array();
		$code = 0;
		exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $file ) . ' 2>&1', $out, $code );
		return $code;
	}

	public function test_config_blocks_have_the_prepend_line(): void {
		$htaccess = Extended::block( ConfigWriter::HTACCESS, '/var/www/baltoro-firewall.php' );
		$this->assertStringContainsString( '<IfModule mod_php.c>', $htaccess );
		$this->assertStringContainsString( '<IfModule LiteSpeed>', $htaccess );
		$this->assertSame( 5, substr_count( $htaccess, 'php_value auto_prepend_file "/var/www/baltoro-firewall.php"' ) );
		$this->assertSame( "auto_prepend_file = '/var/www/baltoro-firewall.php'", Extended::block( ConfigWriter::USER_INI, '/var/www/baltoro-firewall.php' ) );
		$this->assertStringNotContainsString( '"', Extended::block( ConfigWriter::USER_INI, "/var/www/a\"b'.php\nx" ) );
	}

	public function test_user_ini_blocks_go_at_the_end_and_come_out_cleanly(): void {
		$old   = "memory_limit = 256M\n";
		$added = ConfigWriter::insert_block( $old, ConfigWriter::USER_INI, 'firewall', "auto_prepend_file = '/x.php'" );
		$this->assertSame( "memory_limit = 256M\n\n; BEGIN SWPH firewall\nauto_prepend_file = '/x.php'\n; END SWPH firewall\n", $added );
		$this->assertSame( "memory_limit = 256M\n\n", ConfigWriter::remove_block( $added, ConfigWriter::USER_INI, 'firewall' ) );
		$this->assertSame( "; BEGIN SWPH firewall\nauto_prepend_file = '/x.php'\n; END SWPH firewall\n", ConfigWriter::insert_block( '', ConfigWriter::USER_INI, 'firewall', "auto_prepend_file = '/x.php'" ) );
	}

	public function test_a_commented_out_line_is_spotted(): void {
		$ini = ConfigWriter::insert_block( "memory_limit = 256M\n", ConfigWriter::USER_INI, 'firewall', "auto_prepend_file = '/x.php'" );
		$this->assertFalse( Extended::block_disabled( $ini, ConfigWriter::USER_INI ), 'live line' );

		// What Wordfence does to every such line when it adds its own.
		$wordfence = str_replace( 'auto_prepend_file', ';auto_prepend_file', $ini ) . "\n; Wordfence WAF\nauto_prepend_file = '/wordfence-waf.php'\n; END Wordfence WAF\n";
		$this->assertTrue( Extended::block_disabled( $wordfence, ConfigWriter::USER_INI ), 'only our block counts' );

		$this->assertTrue( Extended::block_disabled( str_replace( 'auto_prepend_file', '#auto_prepend_file', $ini ), ConfigWriter::USER_INI ), '# comments too' );
		$this->assertNull( Extended::block_disabled( "memory_limit = 256M\n", ConfigWriter::USER_INI ), 'no block' );

		$htaccess = ConfigWriter::insert_block( "# BEGIN WordPress\n# END WordPress\n", ConfigWriter::HTACCESS, 'firewall', Extended::block( ConfigWriter::HTACCESS, '/x.php' ) );
		$this->assertFalse( Extended::block_disabled( $htaccess, ConfigWriter::HTACCESS ) );
		$this->assertTrue( Extended::block_disabled( str_replace( 'php_value', '# php_value', $htaccess ), ConfigWriter::HTACCESS ) );
	}
}
