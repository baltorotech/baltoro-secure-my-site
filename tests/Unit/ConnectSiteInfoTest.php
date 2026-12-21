<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Connect\SiteInfo;
use SWPH\Score\Checks;
use SWPH\Tests\TestCase;

class ConnectSiteInfoTest extends TestCase {

	protected function set_up() {
		parent::set_up();
		Functions\when( '__' )->returnArg();
		Functions\when( 'home_url' )->justReturn( 'https://shop.example.com/' );
		Functions\when( 'esc_url_raw' )->returnArg();
		Functions\when( 'wp_strip_all_tags' )->alias( 'strip_tags' );
		Functions\when( 'sanitize_text_field' )->returnArg();
		Functions\when( 'wp_unslash' )->returnArg();
		Functions\when( 'get_locale' )->justReturn( 'en_GB' );
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'get_bloginfo' )->alias(
			static function ( $what ) {
				return array(
					'name'        => 'Corner Shop',
					'version'     => '6.7.1',
					'admin_email' => 'admin-secret@example.com',
				)[ $what ] ?? '';
			}
		);
		Functions\when( 'get_option' )->alias(
			static function ( $name ) {
				return 'admin_email' === $name ? 'admin-secret@example.com' : false;
			}
		);
		Functions\when( 'get_plugins' )->justReturn(
			array(
				'akismet/akismet.php'      => array(
					'Name'      => 'Akismet',
					'Version'   => '5.3',
					'Author'    => 'Automattic <author@example.com>',
					'AuthorURI' => 'https://203.0.113.9/',
				),
				'hello.php'                => array(
					'Name'    => 'Hello Dolly',
					'Version' => '1.7.2',
				),
				'baltoro-secure-my-site/baltoro-secure-my-site.php' => array( 'Version' => '1.2.0' ),
			)
		);
		$theme = new class() {
			public function get( $key ) {
				return array(
					'Version' => '1.0',
					'Author'  => 'theme-author@example.com',
				)[ $key ] ?? '';
			}
		};
		Functions\when( 'wp_get_themes' )->justReturn( array( 'twentytwentyfive' => $theme ) );
	}

	private function checks(): array {
		return array(
			array( 'status' => Checks::PASS, 'weight' => 10, 'fix' => 'disable_file_editor', 'title' => 'The file editor is off for admin@example.com' ),
			array( 'status' => Checks::FAIL, 'weight' => 10, 'fix' => 'hide_rest_users', 'title' => 'x' ),
			array( 'status' => Checks::PASS, 'weight' => 10, 'fix' => null, 'title' => 'y' ),
		);
	}

	public function test_the_payload_has_only_the_listed_fields(): void {
		$payload = SiteInfo::collect( true, $this->checks() );
		$this->assertSame( SiteInfo::FIELDS, array_keys( $payload ) );
		$this->assertSame( 'https://shop.example.com/', $payload['url'] );
		$this->assertSame( 'Corner Shop', $payload['title'] );
		$this->assertSame( '6.7', $payload['wp'] );
		$this->assertMatchesRegularExpression( '/^\d+\.\d+$/', $payload['php'] );
		$this->assertSame( 'en_GB', $payload['locale'] );
		$this->assertSame( 66, $payload['score'] );
		$this->assertSame( array( 'disable_file_editor' ), $payload['on'] );
		$this->assertSame(
			array(
				array( 'slug' => 'akismet', 'version' => '5.3' ),
				array( 'slug' => 'hello', 'version' => '1.7.2' ),
				array( 'slug' => 'baltoro-secure-my-site', 'version' => '1.2.0' ),
			),
			$payload['plugins']
		);
		$this->assertSame( array( array( 'slug' => 'twentytwentyfive', 'version' => '1.0' ) ), $payload['themes'] );
	}

	public function test_it_never_contains_the_admin_email_usernames_or_ip_addresses(): void {
		$_SERVER['REMOTE_ADDR'] = '198.51.100.7';
		$json                   = (string) json_encode( SiteInfo::collect( true, $this->checks() ) );
		unset( $_SERVER['REMOTE_ADDR'] );
		$this->assertStringNotContainsString( '@', $json );
		$this->assertStringNotContainsString( 'admin-secret', $json );
		$this->assertStringNotContainsString( 'Automattic', $json );
		$this->assertDoesNotMatchRegularExpression( '/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/', $json );
		$this->assertDoesNotMatchRegularExpression( '/"(name|email|user|login|ip|admin_email)"/', $json );
	}

	public function test_build_drops_anything_not_allowed(): void {
		$payload = SiteInfo::build(
			array(
				'url'         => 'https://a.example/',
				'admin_email' => 'admin@example.com',
				'users'       => array( 'admin' ),
				'ip'          => '203.0.113.1',
				'on'          => array( 'ok_key', 'Bad Key', array( 'x' ), 'admin@example.com' ),
				'server'      => 'IIS',
				'score'       => 140,
				'extensions'  => false,
				'plugins'     => array( array( 'slug' => 'x', 'version' => '1' ) ),
			)
		);
		$this->assertSame( array_slice( SiteInfo::FIELDS, 0, 12 ), array_keys( $payload ) );
		$this->assertSame( array( 'ok_key' ), $payload['on'] );
		$this->assertSame( 'other', $payload['server'] );
		$this->assertSame( 100, $payload['score'] );
	}

	public function test_without_the_switch_no_plugins_or_themes_are_listed(): void {
		$payload = SiteInfo::collect( false, $this->checks() );
		$this->assertFalse( $payload['extensions'] );
		$this->assertArrayNotHasKey( 'plugins', $payload );
		$this->assertArrayNotHasKey( 'themes', $payload );
	}

	public function test_server_families(): void {
		$this->assertSame( 'apache', SiteInfo::server( 'Apache/2.4.58 (Ubuntu)' ) );
		$this->assertSame( 'nginx', SiteInfo::server( 'nginx/1.25.3' ) );
		$this->assertSame( 'litespeed', SiteInfo::server( 'LiteSpeed' ) );
		$this->assertSame( 'other', SiteInfo::server( 'Microsoft-IIS/10.0' ) );
	}
}
