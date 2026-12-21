<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Support\Report;
use SWPH\Tests\TestCase;

class SupportReportTest extends TestCase {

	protected function set_up() {
		parent::set_up();
		Functions\when( '_n' )->alias(
			static function ( $single, $plural, $count ) {
				return 1 === $count ? $single : $plural;
			}
		);
		Functions\when( 'wp_strip_all_tags' )->alias( 'strip_tags' );
	}

	private function rows_by_key( array $rows ): array {
		$out = array();
		foreach ( $rows as $row ) {
			$out[ $row[0] ] = $row[1];
		}
		return $out;
	}

	public function test_private_settings_are_reduced_to_a_word() {
		$rows = $this->rows_by_key(
			Report::settings_rows(
				array(
					'login_slug'          => 'my-secret-door',
					'login_allowlist'     => array( '203.0.113.7', '198.51.100.0/24' ),
					'trusted_proxies'     => array( '10.0.0.1' ),
					'some_future_text'    => 'hunter2',
					'xmlrpc_mode'         => 'limited',
					'ip_header'           => 'HTTP_CF_CONNECTING_IP',
					'twofa_roles'         => array( 'administrator', 'editor' ),
					'disable_file_editor' => true,
					'force_ssl_admin'     => false,
					'login_max_attempts'  => 5,
				)
			)
		);
		$this->assertSame( 'set', $rows['login_slug'] );
		$this->assertSame( '2 entries', $rows['login_allowlist'] );
		$this->assertSame( '1 entry', $rows['trusted_proxies'] );
		$this->assertSame( 'set', $rows['some_future_text'] );
		$this->assertSame( 'limited', $rows['xmlrpc_mode'] );
		$this->assertSame( 'HTTP_CF_CONNECTING_IP', $rows['ip_header'] );
		$this->assertSame( 'administrator, editor', $rows['twofa_roles'] );
		$this->assertSame( 'on', $rows['disable_file_editor'] );
		$this->assertSame( 'off', $rows['force_ssl_admin'] );
		$this->assertSame( '5', $rows['login_max_attempts'] );

		$all = json_encode( $rows );
		foreach ( array( 'my-secret-door', '203.0.113.7', '10.0.0.1', 'hunter2' ) as $secret ) {
			$this->assertStringNotContainsString( $secret, $all );
		}
	}

	public function test_enum_settings_with_odd_values_are_hidden() {
		$rows = $this->rows_by_key( Report::settings_rows( array( 'xmlrpc_mode' => 'on; drop table', 'login_slug' => '' ) ) );
		$this->assertSame( 'set', $rows['xmlrpc_mode'] );
		$this->assertSame( 'not set', $rows['login_slug'] );
	}

	public function test_log_lines_keep_ours_and_hide_private_bits() {
		$log   = implode(
			"\n",
			array(
				'[14-Dec-2026 10:00:00 UTC] PHP Warning: foo in /home/acme/public_html/wp-content/plugins/other/x.php on line 3',
				'[14-Dec-2026 10:00:01 UTC] PHP Warning: bar for admin@example.com from 203.0.113.9 in /home/acme/public_html/wp-content/plugins/baltoro-secure-my-site/src/Gate/Gate.php on line 9',
				'[14-Dec-2026 10:00:02 UTC] PHP Notice: baz in /srv/other/wp-content/plugins/baltoro-secure-my-site/src/Plugin.php on line 1',
			)
		);
		$lines = Report::log_lines( $log, 'baltoro-secure-my-site', '/home/acme/public_html/' );
		$this->assertCount( 2, $lines );
		$this->assertStringContainsString( '[site]/wp-content/plugins/baltoro-secure-my-site/src/Gate/Gate.php', $lines[0] );
		$this->assertStringNotContainsString( 'admin@example.com', $lines[0] );
		$this->assertStringNotContainsString( '203.0.113.9', $lines[0] );
		$this->assertStringNotContainsString( 'acme', $lines[0] );
		$this->assertStringContainsString( '/[home]/wp-content', $lines[1] );
	}

	public function test_log_lines_keep_only_the_last_ones() {
		$log = str_repeat( "x /p/baltoro-secure-my-site/a.php\n", 100 ) . 'last /p/baltoro-secure-my-site/b.php';
		$lines = Report::log_lines( $log, 'baltoro-secure-my-site', '' );
		$this->assertCount( Report::MAX_LOG_LINES, $lines );
		$this->assertStringStartsWith( 'last', end( $lines ) );
	}

	public function test_log_lines_hide_arguments_login_address_and_ipv6() {
		$log   = implode(
			"\n",
			array(
				"#0 /w/wp-content/plugins/baltoro-secure-my-site/src/Login/Protection.php(45): wp_check_password('hunter2', '\$P\$Babc', 1)",
				'[14-Dec-2026 10:00:01 UTC] PHP Warning: GET /my-door?x=1 from 2001:db8::7 and fe80:0:0:0:0:0:0:1 in /w/wp-content/plugins/baltoro-secure-my-site/src/Hardening/LoginUrl.php on line 3',
			)
		);
		$lines = Report::log_lines( $log, 'baltoro-secure-my-site', '/w/', array( 'my-door' ) );
		$this->assertSame( '#0 [site]/wp-content/plugins/baltoro-secure-my-site/src/Login/Protection.php(45): wp_check_password(...)', $lines[0] );
		$this->assertStringNotContainsString( 'hunter2', $lines[0] );
		$this->assertStringNotContainsString( 'my-door', $lines[1] );
		$this->assertStringContainsString( '/[login]?x=1', $lines[1] );
		$this->assertStringNotContainsString( '2001:db8', $lines[1] );
		$this->assertStringNotContainsString( 'fe80', $lines[1] );
		// Times are not addresses.
		$this->assertStringContainsString( '10:00:01 UTC', $lines[1] );
	}

	public function test_database_names() {
		$this->assertSame( 'MariaDB 10.11.6', Report::database( '5.5.5-10.11.6-MariaDB-0ubuntu0.24.04.1' ) );
		$this->assertSame( 'MySQL 8.0.36', Report::database( '8.0.36' ) );
		$this->assertSame( '', Report::database( '' ) );
	}

	public function test_rows_are_single_line_and_capped() {
		$rows = Report::clean_rows( array( array( "a\nb", str_repeat( 'z', 1000 ) . "\r\n<b>x</b>" ), 'bad', array( 'only one' ) ) );
		$this->assertCount( 1, $rows );
		$this->assertSame( 'a b', $rows[0][0] );
		$this->assertSame( Report::MAX_VALUE, strlen( $rows[0][1] ) );
	}

	public function test_payload_has_only_chosen_sections_in_order() {
		$sections = array(
			'plugins'     => array( 'title' => 'P', 'hint' => '', 'rows' => array( array( 'Akismet', '5.3' ) ) ),
			'site'        => array( 'title' => 'S', 'hint' => '', 'rows' => array( array( 'Site', 'https://example.com/' ) ) ),
			'environment' => array( 'title' => 'E', 'hint' => '', 'rows' => array( array( 'PHP', '8.3' ) ) ),
		);
		$payload  = Report::payload( 'It broke', 'Sam', 'sam@example.com', $sections, array( 'plugins', 'environment', 'bogus' ) );
		$this->assertSame( 1, $payload['schema'] );
		$this->assertSame( 'Sam', $payload['name'] );
		$this->assertSame( array( 'environment', 'plugins' ), array_column( $payload['sections'], 'key' ) );
		$this->assertStringNotContainsString( 'example.com/', json_encode( $payload['sections'] ) );
	}

	public function test_section_text_lines_up_values() {
		$text = Report::section_text( array( 'title' => 'Env', 'rows' => array( array( 'PHP', '8.3' ), array( 'WordPress', '7.2' ) ) ) );
		$this->assertSame( "## Env\nPHP:       8.3\nWordPress: 7.2", $text );
	}
}

