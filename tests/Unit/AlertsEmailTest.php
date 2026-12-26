<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;
use SWPH\Alerts\Email;
use SWPH\Score\Checks;
use SWPH\Tests\TestCase;

class AlertsEmailTest extends TestCase {

	use ConnectOptions;

	/** @var array<int,array> */
	private $mails = array();

	/** @var array<int,array> */
	private $requests = array();

	/** @var bool */
	private $mail_ok = true;

	/** @var int */
	private $status = 200;

	/** @var array<string,mixed> */
	private $transients = array();

	protected function set_up() {
		parent::set_up();
		$this->stub_options();
		$this->mails      = array();
		$this->requests   = array();
		$this->transients = array();
		$this->mail_ok    = true;
		$this->status     = 200;
		Functions\when( 'wp_mail' )->alias(
			function ( $to, $subject, $text ) {
				$this->mails[] = compact( 'to', 'subject', 'text' );
				return $this->mail_ok;
			}
		);
		Functions\when( 'wp_safe_remote_request' )->alias(
			function ( $url, $args ) {
				$this->requests[] = array(
					'url'  => $url,
					'body' => json_decode( $args['body'], true ),
					'raw'  => $args['body'],
				);
				return array(
					'response' => array( 'code' => $this->status ),
					'body'     => 200 === $this->status ? '{"ok":true}' : '{"error":"cap"}',
				);
			}
		);
		Functions\when( 'wp_remote_retrieve_body' )->alias( static function ( $r ) { return $r['body']; } );
		Functions\when( 'wp_remote_retrieve_response_code' )->alias( static function ( $r ) { return $r['response']['code']; } );
		Functions\when( 'get_site_transient' )->alias( function ( $k ) { return $this->transients[ $k ] ?? false; } );
		Functions\when( 'set_site_transient' )->alias( function ( $k, $v ) { $this->transients[ $k ] = $v; return true; } );
		Functions\when( 'is_email' )->alias( static function ( $e ) { return false !== strpos( (string) $e, '@' ); } );
		Functions\when( 'home_url' )->justReturn( 'https://shop.example.com/' );
		Functions\when( 'admin_url' )->alias( static function ( $p = '' ) { return 'https://shop.example.com/wp-admin/' . $p; } );
		Functions\when( 'network_admin_url' )->alias( static function ( $p = '' ) { return 'https://shop.example.com/wp-admin/network/' . $p; } );
		Functions\when( '_n' )->alias( static function ( $one, $many, $n ) { return 1 === $n ? $one : $many; } );
		Functions\when( 'get_bloginfo' )->justReturn( '6.7' );
		Functions\when( 'wp_next_scheduled' )->justReturn( false );
		Functions\when( 'wp_clear_scheduled_hook' )->justReturn( 0 );
	}

	private function ready( string $channel = 'site', bool $ses = false ): void {
		$this->connect_account(
			array(
				'verified'     => true,
				'channel'      => $channel,
				'ses_verified' => $ses,
			)
		);
	}

	public function test_nothing_happens_before_connect() {
		Email::on_event( 'malware_found', array( 'count' => 2 ) );
		$this->assertSame( array(), $this->mails );
		$this->assertSame( array(), $this->requests );
		$this->assertArrayNotHasKey( Email::STATE, $this->options );
	}

	public function test_nothing_happens_before_the_address_is_confirmed() {
		$this->connect_account( array( 'channel' => 'site' ) );
		Email::on_event( 'malware_found', array( 'count' => 2 ) );
		$this->assertSame( array(), $this->mails );
		$this->assertSame( array(), $this->requests );
	}

	public function test_urgent_alert_goes_by_site_mail_first() {
		$this->ready( 'site', true );
		Email::on_event( 'malware_found', array( 'count' => 2 ) );
		$this->assertCount( 1, $this->mails );
		$this->assertSame( 'sam@example.com', $this->mails[0]['to'] );
		$this->assertSame( 'Malware found on shop.example.com', $this->mails[0]['subject'] );
		$this->assertStringContainsString( 'The malware scan found 2 suspicious files.', $this->mails[0]['text'] );
		$this->assertSame( array(), $this->requests );
	}

	public function test_site_mail_failure_falls_back_to_baltorotech_when_confirmed_there() {
		$this->ready( 'site', true );
		$this->mail_ok = false;
		Email::on_event( 'admin_created', array( 'role' => 'administrator', 'user' => 'bob@example.com' ) );
		$this->assertCount( 1, $this->mails );
		$this->assertCount( 1, $this->requests );
		$this->assertSame( 'https://connect.baltorotech.com/v1/mail', $this->requests[0]['url'] );
		$this->assertSame(
			array(
				'type'   => 'admin_created',
				'fields' => array( 'role' => 'administrator' ),
			),
			$this->requests[0]['body']
		);
		$this->assertStringNotContainsString( 'bob', $this->requests[0]['raw'] );
	}

	public function test_no_fallback_when_the_address_was_not_confirmed_through_baltorotech() {
		$this->ready( 'site', false );
		$this->mail_ok = false;
		Email::on_event( 'protection_off', array( 'key' => 'module_login' ) );
		$this->assertSame( array(), $this->requests );
		$this->assertSame( 'site_mail', Email::state()['error'] );
		// Not lost: it waits in the digest.
		$this->assertSame( 'protection_off', Email::state()['queue'][0]['type'] );
	}

	public function test_ses_channel_sends_only_type_and_fields() {
		$this->ready( 'ses' );
		Email::on_event( 'plugin_deactivated', array() );
		$this->assertSame( array(), $this->mails );
		$this->assertSame( '{"type":"plugin_deactivated","fields":{}}', $this->requests[0]['raw'] );
	}

	public function test_urgent_alerts_are_throttled_and_repeats_go_to_the_digest() {
		$this->ready();
		Email::on_event( 'malware_found', array( 'count' => 1 ) );
		Email::on_event( 'malware_found', array( 'count' => 3 ) );
		$this->assertCount( 1, $this->mails );
		$this->assertSame( array( 'count' => 3 ), Email::state()['queue'][0]['fields'] );
	}

	public function test_non_urgent_events_wait_for_the_digest_and_counts_add_up() {
		$this->ready();
		Email::on_event( 'login_lockouts', array( 'count' => 2 ) );
		Email::on_event( 'login_lockouts', array( 'count' => 5 ) );
		Email::on_event( 'attack_spike', array( 'blocked' => 60, 'minutes' => 10 ) );
		$this->assertSame( array(), $this->mails );
		$queue = Email::state()['queue'];
		$this->assertCount( 2, $queue );
		$this->assertSame( 7, $queue[0]['fields']['count'] );

		Email::send_digest();
		$this->assertCount( 1, $this->mails );
		$this->assertSame( 'Daily security summary for shop.example.com', $this->mails[0]['subject'] );
		$this->assertStringContainsString( '- 7 login lockouts after failed logins.', $this->mails[0]['text'] );
		$this->assertStringContainsString( '- 60 attacks were blocked in 10 minutes.', $this->mails[0]['text'] );
		$this->assertSame( array(), Email::state()['queue'] );
	}

	public function test_known_flaws_are_urgent_only_when_serious() {
		$this->ready();
		Email::on_event( 'vulnerable_found', array( 'count' => 2, 'serious' => 0 ) );
		$this->assertSame( array(), $this->mails );
		Email::on_event( 'vulnerable_found', array( 'count' => 2, 'serious' => 1, 'plugin' => 'forms' ) );
		$this->assertCount( 1, $this->mails );
		$this->assertStringContainsString( '2 installed plugins or themes may be affected by known security flaws. 1 is rated high or critical.', $this->mails[0]['text'] );
		$this->assertStringContainsString( 'Baltoro Security > Vulnerabilities', $this->mails[0]['text'] );
		$this->assertStringNotContainsString( 'forms', $this->mails[0]['text'] );
		// Within the hour the next one waits and is added up.
		Email::on_event( 'vulnerable_found', array( 'count' => 1, 'serious' => 1 ) );
		$this->assertSame( array( 'count' => 3, 'serious' => 1 ), Email::state()['queue'][0]['fields'] );
	}

	public function test_digest_by_ses_matches_the_worker_contract() {
		$this->ready( 'ses' );
		Email::on_event( 'login_lockouts', array( 'count' => 2 ) );
		Email::send_digest();
		$this->assertSame( '{"type":"digest","digest":[{"type":"login_lockouts","fields":{"count":2}}]}', $this->requests[0]['raw'] );
	}

	public function test_empty_digest_sends_nothing() {
		$this->ready();
		Email::send_digest();
		$this->assertSame( array(), $this->mails );
	}

	public function test_digest_kept_when_sending_fails() {
		$this->ready( 'ses' );
		$this->status = 429;
		Email::on_event( 'login_lockouts', array( 'count' => 2 ) );
		Email::send_digest();
		$this->assertCount( 1, Email::state()['queue'] );
		$this->assertSame( 'cap', Email::state()['error'] );
	}

	public function test_switched_off_choices_are_respected() {
		$this->ready();
		Email::save_settings( array( 'urgent' => false, 'digest' => false, 'weekly' => false ) );
		Email::on_event( 'malware_found', array( 'count' => 1 ) );
		$this->assertSame( array(), $this->mails );
		$this->assertSame( array(), Email::state()['queue'] );
	}

	public function test_daily_cap() {
		$this->ready();
		for ( $i = 0; $i < Email::DAILY_CAP + 5; $i++ ) {
			Email::deliver( 'plugin_deactivated', array(), array() );
		}
		$this->assertCount( Email::DAILY_CAP, $this->mails );
	}

	public function test_fields_are_cleaned_to_the_allowlist() {
		$this->assertNull( Email::clean( 'unknown', array() ) );
		$this->assertNull( Email::clean( 'protection_off', array( 'key' => '<>' ) ) );
		$this->assertSame( array( 'key' => 'module_login' ), Email::clean( 'protection_off', array( 'key' => 'Module_Login', 'ip' => '1.2.3.4' ) ) );
		$this->assertSame( array( 'blocked' => 0, 'minutes' => 1440 ), Email::clean( 'attack_spike', array( 'blocked' => -4, 'minutes' => 99999 ) ) );
	}

	public function test_weekly_report_text_and_next_fix() {
		$checks = array(
			Checks::make( 'g', 'a', Checks::WARN, 10, '', 'disable_pingbacks' ),
			Checks::make( 'g', 'b', Checks::FAIL, 8, '', 'firewall_on' ),
			Checks::make( 'g', 'c', Checks::FAIL, 50, '', 'not_in_the_list' ),
			Checks::make( 'g', 'd', Checks::PASS, 5, '', 'core_scan' ),
		);
		$this->assertSame( 'firewall_on', Email::next_fix( $checks ) );
		$mail = Email::render(
			'weekly',
			array(
				'score'    => 72,
				'blocked'  => 14,
				'scan'     => 'clean',
				'next_fix' => 'firewall_on',
			),
			array()
		);
		$this->assertSame( 'Weekly security report for shop.example.com', $mail['subject'] );
		$this->assertStringContainsString( "Security score: 72/100\nAttacks blocked: 14\nMalware scan: No malware found.\nNext step: Turn the firewall on.", $mail['text'] );
	}

	public function test_every_next_step_is_a_check_fix_id_or_known_to_the_worker() {
		// Same keys as NEXT_FIX in services/connect-worker/src/validate.js.
		$this->assertSame(
			array( 'auto_update_self', 'xmlrpc_limited', 'xmlrpc_off', 'malware_weekly', 'firewall_on', 'hide_errors', 'lock_registration', 'app_passwords_limit', 'header_basic', 'mu_review', 'core_scan', 'disable_file_editor', 'disable_pingbacks', 'hide_rest_users', 'block_author_scans' ),
			array_keys( Email::next_steps() )
		);
	}
}
