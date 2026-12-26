<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Admin\ThemesCleanup;
use SWPH\Hardening\Permissions;
use SWPH\Score\Checks;
use SWPH\Tests\TestCase;

class PermissionsTest extends TestCase {

	private $dir;

	protected function set_up() {
		parent::set_up();
		Functions\when( '__' )->returnArg();
		$this->dir = sys_get_temp_dir() . '/swph-perms-' . uniqid();
		mkdir( $this->dir . '/up/2024', 0755, true );
		file_put_contents( $this->dir . '/up/2024/a.jpg', 'x' );
		file_put_contents( $this->dir . '/up/b.jpg', 'x' );
		file_put_contents( $this->dir . '/outside.txt', 'x' );
		symlink( $this->dir . '/outside.txt', $this->dir . '/up/link' );
		foreach ( array( '/up', '/up/2024' ) as $d ) {
			chmod( $this->dir . $d, 0777 );
		}
		foreach ( array( '/up/2024/a.jpg', '/up/b.jpg', '/outside.txt' ) as $f ) {
			chmod( $this->dir . $f, 0666 );
		}
	}

	protected function tear_down() {
		$it = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $this->dir, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::CHILD_FIRST );
		foreach ( $it as $f ) {
			$f->isDir() && ! $f->isLink() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
		}
		rmdir( $this->dir );
		parent::tear_down();
	}

	private function mode( string $path ): int {
		clearstatcache();
		return fileperms( $this->dir . $path ) & 0777;
	}

	public function test_tighten_closes_everything_inside_but_not_link_targets() {
		$result = Permissions::tighten( $this->dir . '/up', true, microtime( true ) + 5 );
		$this->assertSame( array( 'rest' => array(), 'left' => 0 ), $result );
		$this->assertSame( 0775, $this->mode( '/up' ) );
		$this->assertSame( 0775, $this->mode( '/up/2024' ) );
		$this->assertSame( 0664, $this->mode( '/up/2024/a.jpg' ) );
		$this->assertSame( 0664, $this->mode( '/up/b.jpg' ) );
		$this->assertSame( 0666, $this->mode( '/outside.txt' ) );
	}

	public function test_tighten_leaves_subfolders_alone_when_not_deep() {
		Permissions::tighten( $this->dir . '/up', false, microtime( true ) + 5 );
		$this->assertSame( 0775, $this->mode( '/up' ) );
		$this->assertSame( 0664, $this->mode( '/up/b.jpg' ) );
		$this->assertSame( 0777, $this->mode( '/up/2024' ) );
	}

	public function test_tighten_never_adds_access() {
		chmod( $this->dir . '/up/b.jpg', 0402 );
		Permissions::tighten( $this->dir . '/up', true, microtime( true ) + 5 );
		$this->assertSame( 0400, $this->mode( '/up/b.jpg' ) );
	}

	public function test_tighten_stops_when_out_of_time_and_carries_on() {
		$result = Permissions::tighten( $this->dir . '/up', true, microtime( true ) - 1 );
		$this->assertSame( array( realpath( $this->dir . '/up' ) ), $result['rest'] );
		$result = Permissions::tighten( $this->dir . '/up', true, microtime( true ) + 5, array( realpath( $this->dir ) . '/up/2024' ) );
		$this->assertSame( array(), $result['rest'] );
		$this->assertSame( 0775, $this->mode( '/up/2024' ) );
		$this->assertSame( 0777, $this->mode( '/up' ), 'only the saved folder was left to do' );
	}

	public function test_saved_folders_outside_are_ignored() {
		mkdir( $this->dir . '/other' );
		chmod( $this->dir . '/other', 0777 );
		Permissions::tighten( $this->dir . '/up', true, microtime( true ) + 5, array( realpath( $this->dir ) . '/other', realpath( $this->dir ) . '/up/../other' ) );
		$this->assertSame( 0777, $this->mode( '/other' ) );
		$this->assertSame( 0775, $this->mode( '/up' ) );
	}

	public function test_linked_themes_are_never_deletable() {
		Functions\when( 'untrailingslashit' )->alias( static function ( $p ) { return rtrim( $p, '/' ); } );
		mkdir( $this->dir . '/themes/real', 0755, true );
		symlink( $this->dir . '/up', $this->dir . '/themes/linked' );
		symlink( $this->dir . '/themes', $this->dir . '/themes-link' );
		$this->assertSame( array( 'real' ), ThemesCleanup::deletable( array( 'real', 'linked', 'gone', '../up' ), $this->dir . '/themes' ) );
		$this->assertSame( array(), ThemesCleanup::deletable( array( 'real' ), $this->dir . '/themes-link' ) );
	}

	public function test_files_of_another_account_are_counted_and_not_entered() {
		if ( 0 !== posix_geteuid() ) {
			$this->markTestSkipped( 'Only root can give a file away.' );
		}
		chown( $this->dir . '/up/2024', 65534 );
		chown( $this->dir . '/up/b.jpg', 65534 );
		$result = Permissions::tighten( $this->dir . '/up', true, microtime( true ) + 5 );
		$this->assertSame( 2, $result['left'] );
		$this->assertSame( 0777, $this->mode( '/up/2024' ) );
		$this->assertSame( 0666, $this->mode( '/up/2024/a.jpg' ) );
		$this->assertFalse( Permissions::can_change( $this->dir . '/up/b.jpg' ) );
	}

	public function test_config_target() {
		$this->assertSame( 0640, Permissions::config_target( 0644 ) );
		$this->assertSame( 0640, Permissions::config_target( 0666 ) );
		$this->assertSame( 0600, Permissions::config_target( 0600 ) );
		$this->assertSame( 0440, Permissions::config_target( 0444 ) );
	}

	public function test_open_checks_name_the_problem() {
		$this->assertSame( 'bad', Checks::when_open( 'bad', Checks::make( 'x', 'good', Checks::FAIL, 1 ) )['title'] );
		$this->assertSame( 'bad', Checks::when_open( 'bad', Checks::make( 'x', 'good', Checks::WARN, 1 ) )['title'] );
		$this->assertSame( 'good', Checks::when_open( 'bad', Checks::make( 'x', 'good', Checks::PASS, 1 ) )['title'] );
		$this->assertSame( 'good', Checks::when_open( 'bad', Checks::make( 'x', 'good', Checks::INFO, 0 ) )['title'] );
	}

	public function test_only_unused_themes_can_go() {
		$parents = array( 'astra' => '', 'astra-child' => 'astra', 'old' => '', 'old-child' => 'old', 'live' => '' );
		$spare   = array( 'astra', 'old', 'old-child' );
		$plan    = ThemesCleanup::plan( array( 'live', 'old', 'old-child', '../x' ), $spare, $parents );
		$this->assertSame( array( 'delete' => array( 'old', 'old-child' ), 'needed' => array() ), $plan );
	}

	public function test_a_parent_stays_while_its_child_stays() {
		$parents = array( 'old' => '', 'old-child' => 'old' );
		$plan    = ThemesCleanup::plan( array( 'old' ), array( 'old', 'old-child' ), $parents );
		$this->assertSame( array( 'delete' => array(), 'needed' => array( 'old' ) ), $plan );
	}

	public function test_replaceable_needs_a_wordpress_org_package() {
		$updates = (object) array(
			'response'  => array( 'a' => array( 'package' => 'https://downloads.wordpress.org/theme/a.1.zip' ) ),
			'no_update' => array( 'b' => array( 'package' => 'https://example.com/b.zip' ), 'c' => array( 'package' => 'https://downloads.wordpress.org/theme/c.2.zip' ) ),
		);
		$this->assertSame( array( 'a', 'c' ), ThemesCleanup::replaceable( array( 'a', 'b', 'c', 'd' ), $updates ) );
		$this->assertSame( array(), ThemesCleanup::replaceable( array( 'a' ), false ) );
	}

	public function test_a_partly_done_fix_is_a_note_not_an_error() {
		$this->assertTrue( Permissions::partly_done( new \WP_Error( 'swph_perms_pending', 'x' ) ) );
		$this->assertTrue( Permissions::partly_done( new \WP_Error( 'swph_perms_left', 'x' ) ) );
		$this->assertFalse( Permissions::partly_done( new \WP_Error( 'swph_config_mode', 'x' ) ) );
		$this->assertFalse( Permissions::partly_done( true ) );
	}
}
