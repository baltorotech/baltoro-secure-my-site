<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Admin\Help;
use SWPH\Score\Checks;
use SWPH\Tests\TestCase;

/**
 * Links from the plugin's screens to the help pages on baltorotech.com.
 */
class HelpLinkTest extends TestCase {

	protected function set_up() {
		parent::set_up();
		Functions\when( 'sanitize_key' )->alias(
			function ( $key ) {
				return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( $key ) );
			}
		);
		Functions\when( 'sanitize_title' )->returnArg();
		Functions\when( 'add_query_arg' )->alias(
			function ( $args, $url ) {
				return $url . '?' . http_build_query( $args );
			}
		);
	}

	public function test_topic_link_is_tagged_with_screen_and_topic() {
		$this->assertSame(
			'https://baltorotech.com/plugins/baltoro-secure-my-site/features/wordpress-hardening/disable-xml-rpc/?utm_source=plugin&utm_medium=free&utm_campaign=help&utm_content=hardening-disable-xml-rpc',
			Help::url( 'disable-xml-rpc', '', 'hardening' )
		);
	}

	public function test_setting_link_lands_on_its_anchor() {
		$this->assertSame(
			'https://baltorotech.com/plugins/baltoro-secure-my-site/features/wordpress-login-security/limit-login-attempts/?utm_source=plugin&utm_medium=free&utm_campaign=help&utm_content=settings-never-lock-out#never-lock-out',
			Help::url( 'limit-login-attempts', 'never-lock-out', 'settings' )
		);
	}

	public function test_link_without_a_screen_still_has_a_tag() {
		$this->assertStringContainsString( 'utm_content=get-help', Help::url( 'get-help' ) );
	}

	public function test_heading_text_stays_clean_and_the_icon_sits_beside_it() {
		Functions\when( 'esc_html' )->returnArg();
		Functions\when( 'esc_attr' )->returnArg();
		Functions\when( 'esc_url' )->returnArg();
		Functions\when( '__' )->returnArg();
		$html = Help::heading( 'h1', 'Get help', 'get-help', '', 'help' );
		$this->assertStringStartsWith( '<h1 class="wp-heading-inline">Get help</h1> <a class="swph-help-link"', $html );
		$this->assertStringEndsWith( '<hr class="wp-header-end" />', $html );
		$this->assertStringStartsWith( '<div class="swph-help-heading" id="swph-2fa"><h2>Two-factor login</h2> <a class="swph-help-link"', Help::heading( 'h2', 'Two-factor login', 'two-factor-authentication', '', 'profile', 'swph-2fa' ) );
	}

	public function test_unknown_topic_links_to_the_guides_home() {
		$this->assertStringStartsWith( 'https://baltorotech.com/plugins/baltoro-secure-my-site/features/?', Help::url( 'no-such-topic' ) );
	}

	public function test_every_topic_the_plugin_links_to_has_a_page() {
		$used = array();
		foreach ( new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( dirname( __DIR__, 2 ) . '/src' ) ) as $file ) {
			if ( '.php' !== substr( (string) $file, -4 ) ) {
				continue;
			}
			$code = (string) file_get_contents( (string) $file );
			preg_match_all( "/(?:self::about|Checks::about|Help::(?:icon|more|url))\\(\\s*'([a-z0-9-]+)'/", $code, $m );
			preg_match_all( "/Help::heading\\(\\s*'h[12]',\\s*__\\(\\s*'(?:[^'\\\\]|\\\\.)*',\\s*'baltoro-secure-my-site'\\s*\\),\\s*'([a-z0-9-]+)'/", $code, $h );
			$used = array_merge( $used, $m[1], $h[1] );
		}
		$this->assertNotEmpty( $used );
		foreach ( array_unique( $used ) as $topic ) {
			$this->assertNotSame( '', Help::area( $topic ), "No help page area for topic {$topic}" );
		}
	}

	public function test_checks_carry_their_topic() {
		Functions\when( '__' )->returnArg();
		$check = Checks::about( 'security-headers', Checks::make( 'server', 'Headers', Checks::WARN, 3 ) );
		$this->assertSame( 'security-headers', $check['topic'] );
	}
}
