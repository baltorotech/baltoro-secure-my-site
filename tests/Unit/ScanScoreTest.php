<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Hardening\Permissions;
use SWPH\Scan\Admins;
use SWPH\Scan\CoreFiles;
use SWPH\Scan\MustUse;
use SWPH\Score\Checks;
use SWPH\Score\Files;
use SWPH\Score\Score;
use SWPH\Tests\TestCase;

class ScanScoreTest extends TestCase {

	private $dir;

	protected function set_up() {
		parent::set_up();
		Functions\when( '__' )->returnArg();
		$this->dir = sys_get_temp_dir() . '/swph-core-' . uniqid() . '/';
		mkdir( $this->dir . 'wp-includes', 0777, true );
		mkdir( $this->dir . 'wp-admin', 0777, true );
	}

	protected function tear_down() {
		$it = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $this->dir, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::CHILD_FIRST );
		foreach ( $it as $f ) {
			$f->isDir() ? rmdir( $f->getPathname() ) : unlink( $f->getPathname() );
		}
		rmdir( $this->dir );
		parent::tear_down();
	}

	public function test_power_roles() {
		$roles = array(
			'administrator' => array( 'capabilities' => array( 'manage_options' => true ) ),
			'shop_manager'  => array( 'capabilities' => array( 'edit_users' => true, 'read' => true ) ),
			'editor'        => array( 'capabilities' => array( 'edit_others_posts' => true ) ),
			'weird'         => array( 'capabilities' => array( 'manage_options' => false ) ),
		);
		$this->assertSame( array( 'administrator', 'shop_manager' ), Admins::power_roles( $roles ) );
	}

	public function test_powerful_capabilities() {
		$power = array( 'administrator' );
		$this->assertTrue( Admins::is_powerful( serialize( array( 'administrator' => true ) ), $power ) );
		$this->assertTrue( Admins::is_powerful( serialize( array( 'subscriber' => true, 'promote_users' => true ) ), $power ) );
		$this->assertFalse( Admins::is_powerful( serialize( array( 'subscriber' => true ) ), $power ) );
		$this->assertFalse( Admins::is_powerful( serialize( array( 'administrator' => false ) ), $power ) );
		$this->assertFalse( Admins::is_powerful( 'not serialised', $power ) );
	}

	public function test_capabilities_never_build_objects() {
		$raw = 'O:8:"stdClass":1:{s:13:"administrator";b:1;}';
		$this->assertFalse( Admins::is_powerful( $raw, array( 'administrator' ) ) );
	}

	public function test_must_use_diff() {
		$diff = MustUse::diff(
			array( 'mu-plugins/a.php' => 'h1', 'mu-plugins/b.php' => 'h2', 'object-cache.php' => 'h3' ),
			array( 'mu-plugins/a.php' => 'h1', 'mu-plugins/b.php' => 'CHANGED', 'db.php' => 'h4' )
		);
		$this->assertSame( array( 'db.php' ), $diff['added'] );
		$this->assertSame( array( 'mu-plugins/b.php' ), $diff['changed'] );
		$this->assertSame( array( 'object-cache.php' ), $diff['removed'] );
	}

	public function test_core_compare_finds_changed_missing_and_extra_files() {
		file_put_contents( $this->dir . 'wp-includes/ok.php', 'ok' );
		file_put_contents( $this->dir . 'wp-includes/changed.php', 'evil' );
		file_put_contents( $this->dir . 'wp-admin/shell.php', '<?php' );
		$sums = array(
			'wp-includes/ok.php'              => md5( 'ok' ),
			'wp-includes/changed.php'         => md5( 'original' ),
			'wp-includes/gone.php'            => md5( 'x' ),
			'wp-content/themes/x/style.css'   => md5( 'y' ),
		);
		$result = CoreFiles::compare( $this->dir, $sums, CoreFiles::core_php_files( $this->dir ) );
		$this->assertSame( array( 'wp-includes/changed.php' ), $result['modified'] );
		$this->assertSame( array( 'wp-includes/gone.php' ), $result['missing'] );
		$this->assertSame( array( 'wp-admin/shell.php' ), $result['extra'] );
	}

	public function test_score_weights() {
		$checks = array(
			Checks::make( 'x', 'a', Checks::PASS, 10 ),
			Checks::make( 'x', 'b', Checks::WARN, 10 ),
			Checks::make( 'x', 'c', Checks::FAIL, 20 ),
			Checks::make( 'x', 'obscurity', Checks::INFO, 0 ),
		);
		$this->assertSame( 37, Score::of( $checks ) );
		$this->assertSame( 100, Score::of( array() ) );
		$this->assertSame( 1, Score::counts( $checks )[ Checks::INFO ] );
	}

	public function test_passed_checks_have_no_fix() {
		$check = Checks::make( 'x', 'a', Checks::PASS, 1, '', 'fix_me', 'help' );
		$this->assertNull( $check['fix'] );
		$this->assertSame( '', $check['help'] );
	}

	public function test_config_permission_status() {
		$this->assertSame( Checks::PASS, Files::config_status( 0400 ) );
		$this->assertSame( Checks::PASS, Files::config_status( 0640 ) );
		$this->assertSame( Checks::WARN, Files::config_status( 0644 ) );
		$this->assertSame( Checks::FAIL, Files::config_status( 0664 ) );
		$this->assertSame( Checks::FAIL, Files::config_status( 0666 ) );
	}

	public function test_world_writable() {
		$file = $this->dir . 'open.txt';
		file_put_contents( $file, 'x' );
		chmod( $file, 0666 );
		$closed = $this->dir . 'closed.txt';
		file_put_contents( $closed, 'x' );
		chmod( $closed, 0644 );
		$this->assertSame( array( $file ), Permissions::world_writable( array( $file, $closed, $this->dir . 'missing' ) ) );
	}

	public function test_spare_themes_keep_newest_default() {
		$spare = Files::spare_themes( array( 'astra', 'twentytwentythree', 'twentytwentyfive', 'child' ), 'child', 'astra' );
		$this->assertSame( array( 'twentytwentythree' ), $spare );
		$spare = Files::spare_themes( array( 'twentytwentyfive', 'twentytwentyfour' ), 'twentytwentyfive', 'twentytwentyfive' );
		$this->assertSame( array( 'twentytwentyfour' ), $spare );
	}
}
