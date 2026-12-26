<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Admin\UpdateCheck;
use SWPH\Tests\TestCase;

class UpdateCheckTest extends TestCase {

	const FILE = 'baltoro-secure-my-site/baltoro-secure-my-site.php';

	/** @var mixed What WordPress knows about updates. */
	private $stored;

	protected function set_up() {
		parent::set_up();
		$this->stored = false;
		Functions\when( 'plugin_basename' )->justReturn( self::FILE );
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'is_php_version_compatible' )->alias(
			static function ( $version ) {
				return '' === $version || version_compare( PHP_VERSION, $version, '>=' );
			}
		);
		Functions\when( 'get_site_transient' )->alias(
			function () {
				return $this->stored;
			}
		);
		Functions\when( 'set_site_transient' )->alias(
			function ( $name, $value ) {
				$this->stored = $value;
				return true;
			}
		);
		Functions\when( 'wp_clean_plugins_cache' )->alias(
			function () {
				$this->stored = false;
			}
		);
	}

	private function updates( array $response, array $no_update = array() ): object {
		return (object) array(
			'last_checked' => 1,
			'response'     => $response,
			'no_update'    => $no_update,
		);
	}

	public function test_an_answer_replaces_what_was_known(): void {
		$this->stored = $this->updates( array() );
		$fresh        = $this->updates( array( self::FILE => (object) array( 'new_version' => '9.0.0' ) ) );
		Functions\when( 'wp_update_plugins' )->alias(
			static function () use ( $fresh ) {
				set_site_transient( 'update_plugins', (object) array( 'last_checked' => 2 ) );
				set_site_transient( 'update_plugins', $fresh );
			}
		);
		$this->assertTrue( UpdateCheck::check() );
		$this->assertSame( $fresh, $this->stored );
	}

	public function test_no_answer_puts_back_what_was_known(): void {
		$before       = $this->updates( array( self::FILE => (object) array( 'new_version' => '9.0.0' ) ) );
		$this->stored = $before;
		Functions\when( 'wp_update_plugins' )->alias(
			static function () {
				set_site_transient( 'update_plugins', (object) array( 'last_checked' => 2 ) );
			}
		);
		$this->assertFalse( UpdateCheck::check() );
		$this->assertSame( $before, $this->stored );
	}

	public function test_an_unreadable_answer_counts_as_none(): void {
		$before       = $this->updates( array( self::FILE => (object) array( 'new_version' => '9.0.0' ) ) );
		$this->stored = $before;
		// Another plugin's own updater may still have added itself.
		$empty        = $this->updates( array( 'other/other.php' => (object) array( 'new_version' => '2.0' ) ) );
		Functions\when( 'wp_update_plugins' )->alias(
			static function () use ( $empty ) {
				set_site_transient( 'update_plugins', $empty );
			}
		);
		$this->assertFalse( UpdateCheck::check() );
		$this->assertSame( $before, $this->stored );
	}

	public function test_status_reads_new_current_and_unknown(): void {
		$this->assertSame( 'unknown', UpdateCheck::status()['state'] );

		$this->stored = $this->updates( array() );
		$this->assertSame( 'unknown', UpdateCheck::status()['state'], 'WordPress.org did not mention the plugin' );

		$this->stored = $this->updates( array(), array( self::FILE => (object) array( 'new_version' => '0.0.0' ) ) );
		$this->assertSame( 'current', UpdateCheck::status()['state'] );

		$new          = array(
			'new_version'  => '9.0.0',
			'slug'         => 'baltoro-secure-my-site',
			'package'      => 'https://downloads.wordpress.org/x.zip',
			'requires_php' => '7.4',
		);
		$this->stored = $this->updates( array( self::FILE => (object) $new ) );
		$this->assertSame(
			array(
				'state'       => 'new',
				'version'     => '9.0.0',
				'slug'        => 'baltoro-secure-my-site',
				'installable' => true,
			),
			UpdateCheck::status()
		);

		$this->stored = $this->updates( array( self::FILE => (object) array_merge( $new, array( 'requires_php' => '99.0' ) ) ) );
		$this->assertFalse( UpdateCheck::status()['installable'], 'needs a newer PHP' );

		$this->stored = $this->updates( array( self::FILE => (object) array_merge( $new, array( 'package' => '' ) ) ) );
		$this->assertFalse( UpdateCheck::status()['installable'], 'nothing to download' );
	}

	public function test_only_our_row_and_only_for_people_who_can_update(): void {
		Functions\when( 'admin_url' )->returnArg();
		Functions\when( 'add_query_arg' )->justReturn( 'admin-post.php?action=swph_check_updates' );
		Functions\when( 'wp_nonce_url' )->returnArg();
		Functions\when( 'esc_url' )->returnArg();
		Functions\when( 'esc_attr' )->returnArg();
		Functions\when( 'esc_html__' )->returnArg();
		Functions\when( '__' )->returnArg();

		$this->assertSame( array( 'a' ), UpdateCheck::row_meta( array( 'a' ), 'other/other.php' ) );
		$this->assertCount( 2, UpdateCheck::row_meta( array( 'a' ), self::FILE ) );
		Functions\when( 'current_user_can' )->justReturn( false );
		$this->assertSame( array( 'a' ), UpdateCheck::row_meta( array( 'a' ), self::FILE ) );
	}

	public function test_goes_back_to_the_plugins_screen_only(): void {
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( 'admin_url' )->alias(
			static function ( $path ) {
				return 'https://example.com/wp-admin/' . $path;
			}
		);
		Functions\when( 'wp_parse_url' )->alias( 'parse_url' );
		Functions\when( 'wp_removable_query_args' )->justReturn( array( 'activate' ) );
		Functions\when( 'remove_query_arg' )->alias(
			static function ( $args, $url ) {
				return str_replace( '&activate=true', '', $url );
			}
		);
		$default = 'https://example.com/wp-admin/plugins.php';
		$this->assertSame( $default, UpdateCheck::back( '' ) );
		$this->assertSame( $default, UpdateCheck::back( 'https://example.com/wp-admin/update.php?action=upgrade-plugin' ) );
		$this->assertSame( $default . '?plugin_status=active', UpdateCheck::back( $default . '?plugin_status=active&activate=true' ) );
	}
}
