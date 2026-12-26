<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\ConfigWriter;
use SWPH\Hardening\Accounts;
use SWPH\Hardening\Config;
use SWPH\Hardening\Exposure;
use SWPH\Hardening\Headers;
use SWPH\Hardening\Htaccess;
use SWPH\Hardening\LoginUrl;
use SWPH\Tests\TestCase;

class HardeningTest extends TestCase {

	protected function set_up() {
		parent::set_up();
		Functions\when( '__' )->returnArg();
		Functions\when( 'apply_filters' )->returnArg( 2 );
		Functions\when( 'wp_normalize_path' )->alias( function ( $p ) { return str_replace( '\\', '/', $p ); } );
		Functions\when( 'trailingslashit' )->alias( function ( $p ) { return rtrim( $p, '/\\' ) . '/'; } );
		Functions\when( 'untrailingslashit' )->alias( function ( $p ) { return rtrim( $p, '/\\' ); } );
		Functions\when( 'user_trailingslashit' )->alias( function ( $p ) { return rtrim( $p, '/' ) . '/'; } );
	}

	public function test_rest_user_routes_are_hidden() {
		$this->assertTrue( Exposure::rest_blocked( '/wp/v2/users', true, false ) );
		$this->assertTrue( Exposure::rest_blocked( '/wp/v2/users/1', true, false ) );
		$this->assertTrue( Exposure::rest_blocked( 'wp/v2/users/me', true, false ) );
		$this->assertTrue( Exposure::rest_blocked( '/wp/v2/USERS', true, false ) );
		$this->assertTrue( Exposure::rest_blocked( '/WP/V2/Users/1', true, false ) );
		$this->assertFalse( Exposure::rest_blocked( '/wp/v2/posts', true, false ) );
		$this->assertFalse( Exposure::rest_blocked( '/wp/v2/users-extra', true, false ) );
		$this->assertFalse( Exposure::rest_blocked( '/wp/v2/users', false, false ) );
	}

	public function test_rest_login_only_keeps_public_namespaces_open() {
		$this->assertTrue( Exposure::rest_blocked( '/wp/v2/posts', false, true ) );
		$this->assertFalse( Exposure::rest_blocked( '/', false, true ) );
		$this->assertFalse( Exposure::rest_blocked( '/oembed/1.0/embed', false, true ) );
		$this->assertFalse( Exposure::rest_blocked( '/contact-form-7/v1/contact-forms/5/feedback', false, true ) );
		$this->assertTrue( Exposure::rest_blocked( '/oembed/1.0evil/x', false, true ) );
	}

	public function test_rest_login_only_lets_payment_callbacks_in_and_nothing_near_them() {
		foreach ( Exposure::PAYMENT_CALLBACKS as $route ) {
			$this->assertFalse( Exposure::rest_blocked( $route, true, true ), $route );
			$this->assertFalse( Exposure::rest_blocked( $route . '/', true, true ), $route );
			$this->assertTrue( Exposure::rest_blocked( $route . '/x', true, true ), $route );
			$this->assertTrue( Exposure::rest_blocked( $route . '-x', true, true ), $route );
		}
		foreach ( array( '/wc/v3/orders', '/wc/v3/payments/accounts', '/wc/v3/payments', '/paypal/v1', '/paypal/v1/other' ) as $route ) {
			$this->assertTrue( Exposure::rest_blocked( $route, false, true ), $route );
		}
	}

	public function test_author_scans_are_recognised() {
		$this->assertTrue( Exposure::is_author_scan( '1', array() ) );
		$this->assertTrue( Exposure::is_author_scan( '1,2', array() ) );
		$this->assertTrue( Exposure::is_author_scan( null, array( 'author' => '3' ) ) );
		$this->assertFalse( Exposure::is_author_scan( null, array( 'author' => '3', 'author_name' => 'bob' ) ) );
		$this->assertFalse( Exposure::is_author_scan( null, array() ) );
		$this->assertFalse( Exposure::is_author_scan( 'bob', array() ) );
	}

	public function test_limited_xmlrpc_drops_risky_methods_only() {
		$methods = array(
			'system.multicall' => 'x',
			'pingback.ping'    => 'x',
			'wp.getPosts'      => 'x',
			'jetpack.verify'   => 'x',
		);
		$this->assertSame( array( 'wp.getPosts', 'jetpack.verify' ), array_keys( ( new Exposure() )->limit_xmlrpc( $methods ) ) );
	}

	public function test_headers_follow_settings_and_https() {
		$all = array(
			'header_nosniff'         => true,
			'header_referrer'        => true,
			'header_frames'          => true,
			'header_powered_by'      => true,
			'header_hsts'            => true,
			'header_hsts_subdomains' => false,
		);
		$https = Headers::build( $all, true );
		$this->assertSame( 'nosniff', $https['X-Content-Type-Options'] );
		$this->assertSame( 'SAMEORIGIN', $https['X-Frame-Options'] );
		$this->assertSame( "frame-ancestors 'self'", $https['Content-Security-Policy'] );
		$this->assertSame( '0', $https['X-XSS-Protection'] );
		$this->assertSame( 'max-age=31536000', $https['Strict-Transport-Security'] );
		$this->assertArrayNotHasKey( 'Strict-Transport-Security', Headers::build( $all, false ) );
		$all['header_hsts_subdomains'] = true;
		$this->assertStringContainsString( 'includeSubDomains', Headers::build( $all, true )['Strict-Transport-Security'] );
		$this->assertSame( array(), Headers::build( array(), true ) );
	}

	public function test_htaccess_relative_paths() {
		$this->assertSame( 'wp-content/uploads/', Htaccess::relative( '/var/www/wp-content/uploads', '/var/www' ) );
		$this->assertSame( '', Htaccess::relative( '/var/www/', '/var/www' ) );
		$this->assertSame( 'wp/', Htaccess::relative( '/var/www/wp/', '/var/www/' ) );
		$this->assertNull( Htaccess::relative( '/srv/uploads', '/var/www' ) );
		$this->assertNull( Htaccess::relative( "/var/www/up\nDeny from all", '/var/www' ) );
	}

	public function test_htaccess_rules_are_safe_to_write() {
		foreach ( Htaccess::RULES as $rule ) {
			$text = Htaccess::rule( $rule, 'wp-content/uploads/', '', false, 'wp-content/upgrade/' );
			$this->assertNotSame( '', $text, $rule );
			$this->assertTrue( ConfigWriter::valid_body( ConfigWriter::HTACCESS, $text ), $rule );
		}
		$uploads = Htaccess::rule( 'uploads_php', 'wp-content/uploads/', '' );
		$this->assertStringContainsString( 'RewriteRule ^wp-content/uploads/.*\.(?:php[0-9]?|phtml|phar|pht|phps)(?:/|$) - [NC,F,L]', $uploads );
		$sub = Htaccess::rule( 'includes_php', null, 'wp/' );
		$this->assertStringContainsString( 'RewriteRule ^wp/wp-includes/[^/]+\.php$ - [F,L]', $sub );
	}

	public function test_upgrade_folder_rule_only_matches_that_folder() {
		$text = Htaccess::rule( 'upgrade_php', null, '', false, 'wp-content/upgrade/' );
		$this->assertSame( 1, preg_match( '/^RewriteRule (\S+) - \[NC,F,L\]$/m', $text, $m ) );
		foreach ( array( 'wp-content/upgrade/x.php', 'wp-content/upgrade/a/b/x.PHTML', 'wp-content/upgrade/x.php/y' ) as $path ) {
			$this->assertSame( 1, preg_match( '#' . $m[1] . '#i', $path ), $path );
		}
		foreach ( array( 'wp-admin/upgrade.php', 'wp-admin/network/upgrade.php', 'wp-content/plugins/p/upgrade/x.php', 'wp-content/upgrade/readme.txt', 'wp-content/upgrade.php' ) as $path ) {
			$this->assertSame( 0, preg_match( '#' . $m[1] . '#i', $path ), $path );
		}
		$this->assertSame( '', Htaccess::rule( 'upgrade_php', 'wp-content/uploads/', '' ) );
	}

	public function test_file_blocks_also_work_as_rewrite_rules_for_openlitespeed() {
		// OpenLiteSpeed ignores <FilesMatch> in .htaccess and only reads rewrite rules.
		$sensitive = Htaccess::rule( 'sensitive_files', 'wp-content/uploads/', '' );
		$this->assertStringContainsString( 'RewriteRule (^|/)(?:wp-config\.php|', $sensitive );
		$this->assertStringContainsString( 'debug\.log|error_log)$ - [NC,F,L]', $sensitive );
		$this->assertStringContainsString( 'RewriteRule ^wp-admin/install\.php$ - [NC,F,L]', $sensitive );
		$exposed = Htaccess::rule( 'exposed_files', 'wp-content/uploads/', '' );
		$this->assertStringContainsString( 'RewriteRule (?:\.(sql|sql\.gz|sql\.zip|bak|backup|old|orig|save|swp|swo|log|dist)|~)$ - [NC,F,L]', $exposed );
		foreach ( array( '/wp-config.php', '/readme.html', '/sub/debug.log' ) as $path ) {
			$this->assertSame( 1, preg_match( '#(^|/)(?:' . Htaccess::SENSITIVE . ')$#i', ltrim( $path, '/' ) ), $path );
		}
		foreach ( array( 'db.sql', 'site.sql.gz', 'x.BAK', 'notes~', 'wp-content/error.log' ) as $path ) {
			$this->assertSame( 1, preg_match( '#(?:' . Htaccess::EXPOSED . ')$#i', $path ), $path );
		}
		$this->assertSame( 0, preg_match( '#(?:' . Htaccess::EXPOSED . ')$#i', 'wp-content/uploads/photo.jpg' ) );
	}

	public function test_htaccess_rules_skip_what_does_not_apply() {
		$this->assertSame( '', Htaccess::rule( 'uploads_php', null, '' ) );
		$this->assertSame( '', Htaccess::rule( 'uploads_php', '', '' ) );
		$this->assertSame( '', Htaccess::rule( 'includes_php', null, null ) );
		$this->assertSame( '', Htaccess::rule( 'includes_php', null, '', true ) );
		$this->assertSame( '', Htaccess::rule( 'unknown', '', '' ) );
	}

	public function test_htaccess_folder_names_are_escaped() {
		$text = Htaccess::rule( 'uploads_php', 'my site.files/up+loads/', '' );
		$this->assertStringContainsString( '^my\ site\.files/up\+loads/', $text );
	}

	public function test_htaccess_parse_reads_back_rules() {
		$block   = '# uploads_php' . "\nX\n# no_listing\nOptions -Indexes";
		$content = ConfigWriter::insert_block( "# BEGIN WordPress\n# END WordPress\n", ConfigWriter::HTACCESS, Htaccess::MARKER, $block );
		$this->assertSame( array( 'uploads_php', 'no_listing' ), Htaccess::parse( $content ) );
		$this->assertSame( array(), Htaccess::parse( "# uploads_php\n" ) );
	}

	public function test_debug_constant_found_outside_our_block() {
		$config = "<?php\ndefine( 'WP_DEBUG', true );\n/* That's all, stop editing! */\nrequire_once ABSPATH . 'wp-settings.php';\n";
		$this->assertFalse( Config::defined_elsewhere( $config, 'WP_DEBUG_DISPLAY' ) );
		$ours = ConfigWriter::insert_block( $config, ConfigWriter::WP_CONFIG, Config::DEBUG_MARKER, ConfigWriter::define_line( 'WP_DEBUG_DISPLAY', false ) );
		$this->assertFalse( Config::defined_elsewhere( $ours, 'WP_DEBUG_DISPLAY' ) );
		$this->assertTrue( Config::defined_elsewhere( "<?php\ndefine(\"WP_DEBUG_DISPLAY\", true);\n", 'WP_DEBUG_DISPLAY' ) );
	}

	public function test_app_password_roles() {
		$this->assertTrue( Accounts::role_allowed( array( 'editor', 'author' ), array( 'author' ) ) );
		$this->assertFalse( Accounts::role_allowed( array( 'administrator' ), array( 'editor' ) ) );
		$this->assertFalse( Accounts::role_allowed( array( 'administrator' ), array() ) );
	}

	/**
	 * @dataProvider slugs
	 */
	public function test_login_slug_rules( $slug, $ok ) {
		$this->assertSame( $ok, true === LoginUrl::valid_slug( $slug ) );
	}

	public function slugs() {
		return array(
			'normal'        => array( 'my-door', true ),
			'digits'        => array( 'door2026', true ),
			'too short'     => array( 'abc', false ),
			'upper case'    => array( 'MyDoor', false ),
			'slash'         => array( 'a/b/c/d', false ),
			'dash at end'   => array( 'door-', false ),
			'reserved'      => array( 'login', false ),
			'wp prefix'     => array( 'wp-secret', false ),
			'wp-admin'      => array( 'wp-admin', false ),
			'query'         => array( 'door?x=1', false ),
			'dot'           => array( 'door.php', false ),
		);
	}

	public function test_login_file_paths() {
		$this->assertTrue( LoginUrl::is_login_file( '/wp-login.php' ) );
		$this->assertTrue( LoginUrl::is_login_file( '/blog/WP-LOGIN.PHP' ) );
		$this->assertTrue( LoginUrl::is_login_file( '/wp-register.php' ) );
		$this->assertFalse( LoginUrl::is_login_file( '/wp-login.php.bak/x' ) );
		$this->assertFalse( LoginUrl::is_login_file( '/my-door' ) );
		$this->assertTrue( LoginUrl::is_login_file( '/wp-signup.php' ) );
		$this->assertTrue( LoginUrl::is_login_file( '/wp-activate.php' ) );
	}

	public function test_login_links_are_rewritten() {
		$options = array(
			'permalink_structure' => '/%postname%/',
			'siteurl'             => 'https://example.com/wp',
			'swph_settings'       => array( 'login_slug' => 'my-door' ),
		);
		\SWPH\Settings::flush();
		Functions\when( 'apply_filters' )->alias(
			function ( $hook, $value ) {
				return 'swph_setting_defaults' === $hook ? array( 'login_slug' => '', 'module_loginurl' => true ) : $value;
			}
		);
		Functions\when( 'get_option' )->alias( function ( $k, $d = false ) use ( &$options ) { return $options[ $k ] ?? $d; } );
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'is_ssl' )->justReturn( true );
		Functions\when( 'set_url_scheme' )->returnArg();

		$this->assertSame( 'https://example.com/wp/my-door/', LoginUrl::rewrite( 'https://example.com/wp/wp-login.php' ) );
		$this->assertSame( 'https://example.com/wp/my-door/?action=rp&key=abc', LoginUrl::rewrite( 'https://example.com/wp/wp-login.php?action=rp&key=abc' ) );
		$this->assertSame( 'https://example.com/wp/wp-admin/', LoginUrl::rewrite( 'https://example.com/wp/wp-admin/' ) );
		$this->assertSame( 'https://example.com/wp-login.php.txt', LoginUrl::rewrite( 'https://example.com/wp-login.php.txt' ) );
		$this->assertSame( 'https://example.com/wp/wp-login.php?action=postpass', LoginUrl::rewrite( 'https://example.com/wp/wp-login.php?action=postpass' ) );
		$this->assertSame( 'https://example.com/wp/my-door/?checkemail=confirm', ( new LoginUrl() )->filter_redirect( 'wp-login.php?checkemail=confirm' ) );

		$options['permalink_structure'] = '';
		$this->assertSame( 'https://example.com/wp/?my-door&action=lostpassword', LoginUrl::rewrite( 'https://example.com/wp/wp-login.php?action=lostpassword' ) );
		\SWPH\Settings::flush();
	}
}
