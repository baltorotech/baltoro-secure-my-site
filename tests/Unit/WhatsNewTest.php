<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Admin\WhatsNew;
use SWPH\Tests\TestCase;

class WhatsNewTest extends TestCase {

	/** @var array<string,mixed> */
	private $options = array();

	/** @var string */
	private $dismissed = '';

	protected function set_up() {
		parent::set_up();
		$this->options   = array();
		$this->dismissed = '';
		$options         = &$this->options;
		Functions\when( 'get_site_option' )->alias(
			static function ( $name, $fallback = false ) use ( &$options ) {
				return $options[ $name ] ?? $fallback;
			}
		);
		Functions\when( 'update_site_option' )->alias(
			static function ( $name, $value ) use ( &$options ) {
				$options[ $name ] = $value;
				return true;
			}
		);
		Functions\when( 'get_option' )->alias(
			static function ( $name, $fallback = false ) use ( &$options ) {
				return $options[ 'blog:' . $name ] ?? $fallback;
			}
		);
		$dismissed = &$this->dismissed;
		Functions\when( 'get_user_meta' )->alias(
			static function () use ( &$dismissed ) {
				return $dismissed;
			}
		);
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( '__' )->returnArg();
	}

	private function newest(): string {
		return (string) array_keys( WhatsNew::notes() )[0];
	}

	public function test_every_note_has_text_and_at_most_three_links_to_plugin_pages(): void {
		foreach ( WhatsNew::notes() as $version => $note ) {
			$this->assertMatchesRegularExpression( '/^\d+\.\d+\.\d+$/', (string) $version );
			$this->assertNotSame( '', trim( $note['text'] ) );
			$this->assertLessThanOrEqual( 3, count( $note['links'] ) );
			foreach ( array_keys( $note['links'] ) as $slug ) {
				$this->assertStringStartsWith( 'swph', (string) $slug );
			}
		}
	}

	public function test_an_update_to_a_version_with_notes_shows_them(): void {
		$this->options['blog:swph_version'] = '1.1.4';
		WhatsNew::seen( $this->newest(), time() );
		$this->assertSame( $this->newest(), WhatsNew::pending() );
	}

	public function test_a_first_install_shows_nothing(): void {
		WhatsNew::seen( $this->newest(), time() );
		$this->assertSame( '', WhatsNew::pending() );
		$this->assertSame( $this->newest(), $this->options[ WhatsNew::OPTION ]['last'] );
	}

	public function test_a_version_without_notes_keeps_the_last_notice(): void {
		$this->options[ WhatsNew::OPTION ] = array(
			'last' => $this->newest(),
			'show' => $this->newest(),
			'at'   => time(),
		);
		WhatsNew::seen( '99.0.1', time() );
		$this->assertSame( $this->newest(), WhatsNew::pending() );
		$this->assertSame( '99.0.1', $this->options[ WhatsNew::OPTION ]['last'] );
	}

	public function test_dismissed_or_old_notices_and_other_users_see_nothing(): void {
		$this->options[ WhatsNew::OPTION ] = array(
			'last' => $this->newest(),
			'show' => $this->newest(),
			'at'   => time(),
		);
		$this->assertSame( $this->newest(), WhatsNew::pending() );

		$this->dismissed = $this->newest();
		$this->assertSame( '', WhatsNew::pending(), 'dismissed' );
		$this->dismissed = '';

		$this->options[ WhatsNew::OPTION ]['at'] = time() - ( WhatsNew::DAYS + 1 ) * DAY_IN_SECONDS;
		$this->assertSame( '', WhatsNew::pending(), 'after 30 days' );
		$this->options[ WhatsNew::OPTION ]['at'] = time();

		Functions\when( 'current_user_can' )->justReturn( false );
		$this->assertSame( '', WhatsNew::pending(), 'not an admin' );
	}

	public function test_a_downgrade_shows_nothing(): void {
		$this->options['blog:swph_version'] = '99.0.0';
		WhatsNew::seen( $this->newest(), time() );
		$this->assertSame( '', WhatsNew::pending() );
	}
}
