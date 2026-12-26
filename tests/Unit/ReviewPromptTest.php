<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Admin\ProPromo;
use SWPH\Admin\ReviewPrompt;
use SWPH\Admin\WhatsNew;
use SWPH\Malware\Scan;
use SWPH\Tests\TestCase;

/**
 * The one-time review prompt: only after a win, never at a bad moment.
 */
class ReviewPromptTest extends TestCase {

	use ConnectOptions;

	const NOW = 1800000000;

	protected function set_up() {
		parent::set_up();
		$this->stub_options();
		$this->options[ ProPromo::INSTALLED ] = self::NOW - 30 * DAY_IN_SECONDS;
		Functions\when( 'current_user_can' )->justReturn( true );
		Functions\when( 'get_current_user_id' )->justReturn( 1 );
		Functions\when( 'get_user_meta' )->justReturn( '' );
	}

	public function test_nothing_to_celebrate_means_no_prompt(): void {
		$this->assertSame( '', ReviewPrompt::due( self::NOW ) );
		ReviewPrompt::scored( 89 );
		$this->assertSame( '', ReviewPrompt::due( self::NOW ) );
	}

	public function test_a_high_score_is_a_win(): void {
		ReviewPrompt::scored( 90 );
		$this->assertSame( 'score', ReviewPrompt::due( self::NOW ) );
	}

	public function test_only_a_denied_account_is_a_win(): void {
		ReviewPrompt::decided( 5, 'approve' );
		ReviewPrompt::decided( 5, 'revoke' );
		ReviewPrompt::decided( 0, 'role:editor' );
		$this->assertSame( '', ReviewPrompt::due( self::NOW ) );
		ReviewPrompt::decided( 5, 'deny' );
		$this->assertSame( 'admin', ReviewPrompt::due( self::NOW ) );
	}

	public function test_never_in_the_first_week(): void {
		ReviewPrompt::scored( 100 );
		$this->options[ ProPromo::INSTALLED ] = self::NOW - 6 * DAY_IN_SECONDS;
		$this->assertSame( '', ReviewPrompt::due( self::NOW ) );
	}

	public function test_never_next_to_the_whats_new_notice(): void {
		ReviewPrompt::scored( 100 );
		$this->options[ WhatsNew::OPTION ] = array(
			'show' => (string) array_keys( WhatsNew::notes() )[0],
			'at'   => time(),
		);
		$this->assertSame( '', ReviewPrompt::due( self::NOW ) );
	}

	public function test_never_while_a_malware_finding_is_open(): void {
		ReviewPrompt::scored( 100 );
		$this->options[ Scan::STATE ] = array(
			'status' => 'done',
			'found'  => array(
				array(
					'path' => 'wp-content/uploads/x.php',
					'hash' => 'abc',
				),
			),
		);
		$this->assertSame( '', ReviewPrompt::due( self::NOW ) );
	}

	public function test_it_ends_after_two_weeks_or_an_answer_and_a_new_win_does_not_restart_it(): void {
		ReviewPrompt::scored( 100 );
		$this->options[ ReviewPrompt::OPTION ] = array( 'win' => 'score', 'shown' => self::NOW - 13 * DAY_IN_SECONDS );
		$this->assertSame( 'score', ReviewPrompt::due( self::NOW ) );
		$this->options[ ReviewPrompt::OPTION ] = array( 'win' => 'score', 'shown' => self::NOW - 15 * DAY_IN_SECONDS );
		$this->assertSame( '', ReviewPrompt::due( self::NOW ) );
		$this->options[ ReviewPrompt::OPTION ] = array( 'done' => self::NOW - 1 );
		ReviewPrompt::scored( 100 );
		ReviewPrompt::decided( 5, 'deny' );
		$this->assertSame( '', ReviewPrompt::due( self::NOW ) );
	}
}
