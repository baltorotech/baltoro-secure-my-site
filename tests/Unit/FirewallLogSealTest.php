<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Firewall\Engine;
use SWPH\Firewall\Log;
use SWPH\Malware\Sealed;
use SWPH\Settings;
use SWPH\Tests\TestCase;

/**
 * Log entries from before 1.3.2 are sealed in the log they are in, and run
 * comments are read to the end.
 */
class FirewallLogSealTest extends TestCase {

	/**
	 * Every read, write and change of site, in order.
	 *
	 * @var array<int,string>
	 */
	private $calls = array();

	/**
	 * What was saved last.
	 *
	 * @var mixed
	 */
	private $saved;

	private function log( string $path, bool $multisite ): void {
		Settings::flush();
		$this->calls = array();
		$this->saved = null;
		$log         = array( 'total' => 7, 'entries' => array( array( 'path' => $path, 'where' => 'path' ) ) );
		Functions\when( 'is_multisite' )->justReturn( $multisite );
		foreach ( array( 'get_option', 'get_site_option' ) as $read ) {
			Functions\when( $read )->alias( function () use ( $read, $log ) {
				$this->calls[] = $read;
				return $log;
			} );
		}
		foreach ( array( 'update_option', 'update_site_option' ) as $write ) {
			Functions\when( $write )->alias( function ( $name, $value ) use ( $write ) {
				$this->calls[] = $write;
				$this->saved   = $value;
				return true;
			} );
		}
		Functions\when( 'switch_to_blog' )->alias( function ( $site ) {
			$this->calls[] = 'to ' . $site;
		} );
		Functions\when( 'restore_current_blog' )->alias( function () {
			$this->calls[] = 'back';
		} );
	}

	public function test_an_old_entry_is_sealed_in_the_log_it_is_in(): void {
		$bad = '/?x=<script>eval(1)</script>';

		$this->log( $bad, true );
		Log::reseal( 0 );
		$this->assertSame( array( 'get_site_option', 'update_site_option' ), $this->calls );
		$this->assertSame( Sealed::seal( $bad ), $this->saved['entries'][0]['path'] );
		$this->assertSame( 7, $this->saved['total'] );

		$this->log( $bad, true );
		Log::reseal( 1 );
		$this->assertSame( array( 'to 1', 'get_option', 'update_option', 'back' ), $this->calls );
		$this->assertSame( Sealed::seal( $bad ), $this->saved['entries'][0]['path'] );

		$this->log( $bad, false );
		Log::reseal( 1 );
		$this->assertSame( array( 'get_option', 'update_option' ), $this->calls );
	}

	public function test_a_log_with_nothing_to_seal_is_not_saved_again(): void {
		$this->log( '/wp-login.php', true );
		Log::reseal( 1 );
		$this->assertSame( array( 'to 1', 'get_option', 'back' ), $this->calls );

		$this->log( Sealed::seal( '/?x=<b>' ), true );
		Log::reseal( 0 );
		$this->assertSame( array( 'get_site_option' ), $this->calls, 'sealed once is enough' );
	}

	public function test_what_a_comment_runs_is_read_to_the_end(): void {
		$run = new \ReflectionMethod( Engine::class, 'run_comments' );
		if ( PHP_VERSION_ID < 80100 ) {
			$run->setAccessible( true );
		}
		$this->assertSame( ' a ', $run->invoke( null, '1 /*! a */ b' ) );
		$this->assertSame( ' a b', $run->invoke( null, '1 /*! a b' ), 'never closed' );
		$this->assertSame( ' a b', $run->invoke( null, '1 */ /*! a b' ), 'the only end comes before the start' );
		$this->assertSame( '', $run->invoke( null, '1 /* a */ b' ) );
	}
}
