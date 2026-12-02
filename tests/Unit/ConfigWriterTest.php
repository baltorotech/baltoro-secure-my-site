<?php
namespace SWPH\Tests\Unit;

use SWPH\ConfigWriter as W;
use SWPH\Tests\TestCase;

class ConfigWriterTest extends TestCase {

	const CONFIG = "<?php\ndefine( 'DB_NAME', 'wp' );\n\n/* That's all, stop editing! Happy publishing. */\nrequire_once ABSPATH . 'wp-settings.php';\n";
	const HTACCESS = "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n";

	public function test_wp_config_block_goes_above_stop_editing_line() {
		$new = W::insert_block( self::CONFIG, W::WP_CONFIG, 'file-edit', W::define_line( 'DISALLOW_FILE_EDIT', true ) );
		$this->assertNotNull( $new );
		$this->assertLessThan( strpos( $new, "/* That's all" ), strpos( $new, '// BEGIN SWPH file-edit' ) );
		$this->assertStringContainsString( "define( 'DB_NAME', 'wp' );", $new );
		$this->assertStringContainsString( "define( 'DISALLOW_FILE_EDIT', true );", $new );
	}

	public function test_wp_config_falls_back_to_require_line() {
		$config = "<?php\nrequire_once ABSPATH . 'wp-settings.php';\n";
		$new    = W::insert_block( $config, W::WP_CONFIG, 'x', W::define_line( 'SWPH_A', true ) );
		$this->assertLessThan( strpos( $new, 'require_once' ), strpos( $new, '// BEGIN SWPH x' ) );
	}

	public function test_wp_config_refuses_without_anchor() {
		$this->assertNull( W::insert_block( "<?php\n// custom loader\n", W::WP_CONFIG, 'x', W::define_line( 'SWPH_A', true ) ) );
	}

	public function test_htaccess_block_goes_first_and_keeps_wordpress_block() {
		$new = W::insert_block( self::HTACCESS, W::HTACCESS, 'uploads', 'Options -Indexes' );
		$this->assertSame( 0, strpos( $new, '# BEGIN SWPH uploads' ) );
		$this->assertStringContainsString( self::HTACCESS, $new );
	}

	public function test_insert_replaces_old_copy_and_remove_restores_original() {
		$once  = W::insert_block( self::HTACCESS, W::HTACCESS, 'uploads', 'A' );
		$twice = W::insert_block( $once, W::HTACCESS, 'uploads', 'B' );
		$this->assertSame( 1, substr_count( $twice, '# BEGIN SWPH uploads' ) );
		$this->assertStringContainsString( "\nB\n", $twice );
		$this->assertSame( self::HTACCESS, W::remove_block( $twice, W::HTACCESS, 'uploads' ) );

		$config = W::insert_block( self::CONFIG, W::WP_CONFIG, 'a', W::define_line( 'SWPH_A', 1 ) );
		$this->assertSame( self::CONFIG, W::remove_block( $config, W::WP_CONFIG, 'a' ) );
	}

	public function test_remove_leaves_other_blocks() {
		$c = W::insert_block( self::HTACCESS, W::HTACCESS, 'one', '1' );
		$c = W::insert_block( $c, W::HTACCESS, 'two', '2' );
		$c = W::remove_block( $c, W::HTACCESS, 'one' );
		$this->assertStringContainsString( '# BEGIN SWPH two', $c );
		$this->assertStringNotContainsString( '# BEGIN SWPH one', $c );
	}

	public function test_rejects_bad_marker() {
		$this->assertNull( W::insert_block( self::HTACCESS, W::HTACCESS, "x\n# END WordPress", 'a' ) );
	}

	/**
	 * @dataProvider unsafe_defines
	 */
	public function test_define_line_rejects_unsafe_input( $name, $value ) {
		$this->assertNull( W::define_line( $name, $value ) );
	}

	public function unsafe_defines() {
		return array(
			'lowercase name'  => array( 'wp_debug', true ),
			'code in name'    => array( "X'); system('id", true ),
			'quote in value'  => array( 'X', "a'); system('id" ),
			'array value'     => array( 'X', array( 1 ) ),
			'float value'     => array( 'X', 1.5 ),
			'newline value'   => array( 'X', "a\nb" ),
		);
	}

	public function test_define_line_values() {
		$this->assertSame( "if ( ! defined( 'WP_DEBUG_DISPLAY' ) ) { define( 'WP_DEBUG_DISPLAY', false ); }", W::define_line( 'WP_DEBUG_DISPLAY', false ) );
		$this->assertStringContainsString( '300', W::define_line( 'SWPH_X', 300 ) );
		$this->assertStringContainsString( "'direct'", W::define_line( 'FS_METHOD', 'direct' ) );
	}

	public function test_wp_config_anchor_with_parentheses() {
		$config = "<?php\nrequire_once(ABSPATH . 'wp-settings.php');\n";
		$this->assertNotNull( W::insert_block( $config, W::WP_CONFIG, 'x', W::define_line( 'SWPH_A', true ) ) );
	}

	public function test_wp_config_body_must_be_define_lines() {
		$this->assertNull( W::insert_block( self::CONFIG, W::WP_CONFIG, 'x', 'system("id");' ) );
		$this->assertNull( W::insert_block( self::CONFIG, W::WP_CONFIG, 'x', '' ) );
	}

	public function test_body_with_marker_is_rejected() {
		$this->assertNull( W::insert_block( self::HTACCESS, W::HTACCESS, 'up', "A\n# END SWPH up\nEVIL" ) );
	}

	public function test_broken_block_is_refused_not_wiped() {
		$broken = "# BEGIN SWPH up\nA\n" . self::HTACCESS;
		$this->assertNull( W::remove_block( $broken, W::HTACCESS, 'up' ) );
		$this->assertNull( W::insert_block( $broken, W::HTACCESS, 'up', 'B' ) );
	}

	public function test_similar_marker_names_do_not_match() {
		$c = W::insert_block( self::HTACCESS, W::HTACCESS, 'up-old', 'A' );
		$this->assertSame( $c, W::remove_block( $c, W::HTACCESS, 'up' ) );
	}

	public function test_large_file_is_kept() {
		$big = self::HTACCESS . str_repeat( "Header set X-Test 1\n", 60000 );
		$c   = W::insert_block( $big, W::HTACCESS, 'up', 'A' );
		$this->assertStringContainsString( self::HTACCESS, $c );
		$this->assertSame( $big, W::remove_block( $c, W::HTACCESS, 'up' ) );
	}

	public function test_crlf_files() {
		$crlf = str_replace( "\n", "\r\n", self::HTACCESS );
		$c    = W::insert_block( $crlf, W::HTACCESS, 'up', 'A' );
		$this->assertSame( $crlf, W::remove_block( $c, W::HTACCESS, 'up' ) );
	}

	public function test_trailing_newline_in_names_is_rejected() {
		$this->assertNull( W::insert_block( self::HTACCESS, W::HTACCESS, "up\n", 'A' ) );
		$this->assertNull( W::define_line( "ABC\n", true ) );
		$this->assertNull( W::define_line( 'ABC', "v\n" ) );
	}

	public function test_parse_check() {
		$this->assertTrue( W::parses( self::CONFIG ) );
		$this->assertFalse( W::parses( "<?php\ndefine( 'A', ;\n" ) );
	}
}
