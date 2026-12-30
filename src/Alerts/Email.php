<?php
/**
 * Security alerts by email for connected sites.
 *
 * @package SWPH
 */

namespace SWPH\Alerts;

use SWPH\Admin\NotificationsPage;
use SWPH\Admin\Page;
use SWPH\Connect\Account;
use SWPH\Connect\Client;
use SWPH\Connect\Connect;
use SWPH\Firewall\Log;
use SWPH\Malware\Scan;
use SWPH\Module;
use SWPH\Score\Checks;
use SWPH\Score\Score;

defined( 'ABSPATH' ) || exit;

/**
 * Urgent alerts, a daily digest and a weekly report, sent to the address that
 * opted in on the Connect screen.
 *
 * Mail goes through the site's own wp_mail when the email check passed that
 * way. BaltoroTech's mail service (POST /v1/mail, Amazon SES) is used when the
 * check passed through it, or as a fallback when wp_mail fails and the address
 * was also confirmed there. The Worker only ever gets the alert type and
 * allowlisted numbers or keys; it builds the email from fixed templates.
 * Nothing runs unless Account::is_connected() and the address is confirmed.
 */
final class Email implements Module {

	/**
	 * Settings: which emails the owner wants.
	 */
	const OPTION = 'swph_email_alerts';

	/**
	 * State: queued digest items, today's send count, last failure.
	 */
	const STATE = 'swph_email_alerts_state';

	/**
	 * Cron hooks (uninstall.php clears these names).
	 */
	const DIGEST_HOOK = 'swph_alerts_digest';
	const WEEKLY_HOOK = 'swph_alerts_weekly';

	/**
	 * Site transient prefix: urgent alerts of one type at most once an hour;
	 * repeats go into the digest.
	 */
	const THROTTLE = 'swph_mail_sent_';

	/**
	 * Most emails a site sends a day by any route (the Worker has its own cap).
	 */
	const DAILY_CAP = 20;

	/**
	 * Most items kept for one digest (the Worker accepts 50).
	 */
	const MAX_DIGEST = 50;

	/**
	 * Admin form actions.
	 */
	const SAVE = 'swph_email_save';
	const TEST = 'swph_email_test';

	/**
	 * Types sent at once. The rest go into the daily digest.
	 */
	const URGENT = array( 'malware_found', 'admin_created', 'protection_off', 'plugin_deactivated', 'vulnerable_found' );

	/**
	 * Fields allowed for each type, as in the Worker's ALERT_FIELDS:
	 * 'count' = whole number 0 or more, 'key' = lowercase key, 'minutes' = 1 to 1440.
	 */
	const FIELDS = array(
		'malware_found'      => array( 'count' => 'count' ),
		'admin_created'      => array( 'role' => 'key' ),
		'attack_spike'       => array(
			'blocked' => 'count',
			'minutes' => 'minutes',
		),
		'login_lockouts'     => array( 'count' => 'count' ),
		'protection_off'     => array( 'key' => 'key' ),
		'plugin_deactivated' => array(),
		'vulnerable_found'   => array(
			'count'   => 'count',
			'serious' => 'count',
		),
	);

	/**
	 * Defaults for the settings.
	 */
	const DEFAULTS = array(
		'urgent' => true,
		'digest' => true,
		'weekly' => true,
	);

	/**
	 * Register hooks.
	 */
	public function register(): void {
		if ( Account::disabled() ) {
			return;
		}
		add_action( Events::ACTION, array( __CLASS__, 'on_event' ), 20, 2 );
		add_action( self::DIGEST_HOOK, array( __CLASS__, 'send_digest' ) );
		add_action( self::WEEKLY_HOOK, array( __CLASS__, 'send_weekly' ) );
		add_action( 'admin_init', array( __CLASS__, 'sync_schedule' ) );
		add_action( 'swph_notifications_sections', array( __CLASS__, 'render_section' ) );
		add_action( 'admin_post_' . self::SAVE, array( __CLASS__, 'handle_save' ) );
		add_action( 'admin_post_' . self::TEST, array( __CLASS__, 'handle_test' ) );
	}

	/**
	 * Whether emails can go out: connected, and the address confirmed by code.
	 */
	public static function ready(): bool {
		return Account::is_connected() && Account::verified() && '' !== Account::channel() && is_email( Account::email() );
	}

	/**
	 * The owner's choices.
	 *
	 * @return array{urgent:bool,digest:bool,weekly:bool}
	 */
	public static function settings(): array {
		$stored = get_site_option( self::OPTION, array() );
		$stored = is_array( $stored ) ? $stored : array();
		$out    = self::DEFAULTS;
		foreach ( self::DEFAULTS as $key => $unused ) {
			if ( array_key_exists( $key, $stored ) ) {
				$out[ $key ] = (bool) $stored[ $key ];
			}
		}
		return $out;
	}

	/**
	 * Save the owner's choices.
	 *
	 * @param array<string,bool> $settings urgent, digest, weekly.
	 */
	public static function save_settings( array $settings ): void {
		$value = array();
		foreach ( self::DEFAULTS as $key => $unused ) {
			$value[ $key ] = ! empty( $settings[ $key ] );
		}
		self::put( self::OPTION, $value );
		self::sync_schedule();
	}

	/**
	 * Queued digest items, today's count and the last failure.
	 *
	 * @return array{queue:array<int,array{type:string,fields:array}>,day:string,sent:int,error:string}
	 */
	public static function state(): array {
		$stored = get_site_option( self::STATE, array() );
		$stored = is_array( $stored ) ? $stored : array();
		return array(
			'queue' => array_values( array_filter( (array) ( $stored['queue'] ?? array() ), 'is_array' ) ),
			'day'   => (string) ( $stored['day'] ?? '' ),
			'sent'  => (int) ( $stored['sent'] ?? 0 ),
			'error' => (string) ( $stored['error'] ?? '' ),
		);
	}

	/**
	 * Save the state.
	 *
	 * @param array<string,mixed> $state State.
	 */
	private static function save_state( array $state ): void {
		self::put( self::STATE, $state );
	}

	/**
	 * Keep the digest and weekly crons in step with the settings and connection.
	 */
	public static function sync_schedule(): void {
		$settings = self::settings();
		$ready    = self::ready();
		foreach ( array(
			self::DIGEST_HOOK => array( 'daily', $ready && $settings['digest'] ),
			self::WEEKLY_HOOK => array( 'weekly', $ready && $settings['weekly'] ),
		) as $hook => list( $recurrence, $wanted ) ) {
			$next = wp_next_scheduled( $hook );
			if ( $wanted && ! $next ) {
				// Spread sites over the day so the Worker never sees them all at once.
				wp_schedule_event( time() + HOUR_IN_SECONDS + wp_rand( 0, DAY_IN_SECONDS ), $recurrence, $hook );
			} elseif ( ! $wanted && $next ) {
				wp_clear_scheduled_hook( $hook );
			}
		}
	}

	/**
	 * Fields for a type, cleaned to the allowlist. Null if the type is unknown.
	 *
	 * @param string              $type   Event type.
	 * @param array<string,mixed> $fields Event fields.
	 * @return array<string,int|string>|null
	 */
	public static function clean( string $type, array $fields ): ?array {
		if ( ! isset( self::FIELDS[ $type ] ) ) {
			return null;
		}
		$out = array();
		foreach ( self::FIELDS[ $type ] as $name => $kind ) {
			$value = $fields[ $name ] ?? null;
			if ( 'key' === $kind ) {
				$value = substr( preg_replace( '/[^a-z0-9_]/', '', strtolower( (string) $value ) ), 0, 60 );
				if ( '' === $value ) {
					return null;
				}
			} elseif ( 'minutes' === $kind ) {
				$value = max( 1, min( 1440, (int) $value ) );
			} else {
				$value = max( 0, min( 1000000000, (int) $value ) );
			}
			$out[ $name ] = $value;
		}
		return $out;
	}

	/**
	 * A security event: send it now if urgent, else keep it for the digest.
	 *
	 * @param string              $type   Event type.
	 * @param array<string,mixed> $fields Event fields.
	 */
	public static function on_event( $type, $fields = array() ): void {
		$type   = (string) $type;
		$fields = self::clean( $type, is_array( $fields ) ? $fields : array() );
		if ( null === $fields || ! self::ready() ) {
			return;
		}
		$settings = self::settings();
		// Flaws that are not serious can wait for the daily summary.
		$urgent = in_array( $type, self::URGENT, true ) && ( 'vulnerable_found' !== $type || $fields['serious'] > 0 );
		if ( $urgent && $settings['urgent'] && ! get_site_transient( self::THROTTLE . $type ) ) {
			set_site_transient( self::THROTTLE . $type, 1, HOUR_IN_SECONDS );
			if ( self::deliver( $type, $fields, array() ) ) {
				return;
			}
		}
		if ( $settings['digest'] ) {
			self::queue( $type, $fields );
		}
	}

	/**
	 * Keep an item for the digest. Counts of the same kind are added up.
	 *
	 * @param string                   $type   Event type.
	 * @param array<string,int|string> $fields Clean fields.
	 */
	public static function queue( string $type, array $fields ): void {
		$state = self::state();
		foreach ( $state['queue'] as $i => $item ) {
			if ( $item['type'] !== $type ) {
				continue;
			}
			if ( in_array( $type, array( 'login_lockouts', 'malware_found' ), true ) ) {
				$state['queue'][ $i ]['fields']['count'] = (int) $item['fields']['count'] + (int) $fields['count'];
				self::save_state( $state );
				return;
			}
			if ( 'vulnerable_found' === $type ) {
				$state['queue'][ $i ]['fields'] = array(
					'count'   => (int) $item['fields']['count'] + (int) $fields['count'],
					'serious' => (int) $item['fields']['serious'] + (int) $fields['serious'],
				);
				self::save_state( $state );
				return;
			}
			if ( $item['fields'] === $fields ) {
				return;
			}
		}
		if ( count( $state['queue'] ) < self::MAX_DIGEST ) {
			$state['queue'][] = array(
				'type'   => $type,
				'fields' => $fields,
			);
			self::save_state( $state );
		}
	}

	/**
	 * Daily cron: send the digest, if anything happened.
	 */
	public static function send_digest(): void {
		$state = self::state();
		if ( array() === $state['queue'] || ! self::ready() || ! self::settings()['digest'] ) {
			return;
		}
		if ( self::deliver( 'digest', array(), $state['queue'] ) ) {
			$state          = self::state();
			$state['queue'] = array();
			self::save_state( $state );
		}
	}

	/**
	 * Weekly cron: send the weekly report.
	 */
	public static function send_weekly(): void {
		if ( self::ready() && self::settings()['weekly'] ) {
			self::deliver( 'weekly', self::weekly_fields( Checks::all(), time() ), array() );
		}
	}

	/**
	 * The weekly report's numbers.
	 *
	 * @param array[] $checks Score checks.
	 * @param int     $now    Unix time.
	 * @return array{score:int,blocked:int,scan:string,next_fix:string}
	 */
	public static function weekly_fields( array $checks, int $now ): array {
		$scan = Scan::last();
		$ran  = (int) ( $scan['finished'] ?? 0 ) > $now - WEEK_IN_SECONDS;
		return array(
			'score'    => max( 0, min( 100, Score::of( $checks ) ) ),
			'blocked'  => max( 0, Log::blocked_since( 7, $now ) ),
			'scan'     => $ran ? ( array() === Scan::open_findings( $scan ) && array() === Scan::alarming_rows( $scan ) ? 'clean' : 'found' ) : 'not_run',
			'next_fix' => self::next_fix( $checks ),
		);
	}

	/**
	 * The heaviest failing or warning check that has a known next step.
	 *
	 * @param array[] $checks Score checks.
	 */
	public static function next_fix( array $checks ): string {
		$known = self::next_steps();
		$best  = '';
		$top   = -1;
		foreach ( $checks as $check ) {
			$fix    = (string) ( $check['fix'] ?? '' );
			$status = (string) ( $check['status'] ?? '' );
			if ( '' === $fix || ! isset( $known[ $fix ] ) || ! in_array( $status, array( Checks::FAIL, Checks::WARN ), true ) ) {
				continue;
			}
			$weight = (int) ( $check['weight'] ?? 0 ) * ( Checks::FAIL === $status ? 2 : 1 );
			if ( $weight > $top ) {
				$top  = $weight;
				$best = $fix;
			}
		}
		return $best;
	}

	/**
	 * Next steps the weekly report can name, as in the Worker's NEXT_FIX.
	 *
	 * @return array<string,string>
	 */
	public static function next_steps(): array {
		return array(
			'auto_update_self'    => __( 'Turn on automatic updates for Baltoro Secure My Site.', 'baltoro-secure-my-site' ),
			'xmlrpc_limited'      => __( 'Limit XML-RPC.', 'baltoro-secure-my-site' ),
			'xmlrpc_off'          => __( 'Turn XML-RPC off.', 'baltoro-secure-my-site' ),
			'malware_weekly'      => __( 'Run a malware scan every week.', 'baltoro-secure-my-site' ),
			'firewall_on'         => __( 'Turn the firewall on.', 'baltoro-secure-my-site' ),
			'hide_errors'         => __( 'Hide PHP errors from visitors.', 'baltoro-secure-my-site' ),
			'lock_registration'   => __( 'Stop new visitors from registering as administrators.', 'baltoro-secure-my-site' ),
			'app_passwords_limit' => __( 'Limit application passwords to the roles that use them.', 'baltoro-secure-my-site' ),
			'header_basic'        => __( 'Add the basic security headers.', 'baltoro-secure-my-site' ),
			'mu_review'           => __( 'Review the must-use plugins.', 'baltoro-secure-my-site' ),
			'core_scan'           => __( 'Check the WordPress core files.', 'baltoro-secure-my-site' ),
			'disable_file_editor' => __( 'Turn off the file editor in the dashboard.', 'baltoro-secure-my-site' ),
			'disable_pingbacks'   => __( 'Turn off pingbacks.', 'baltoro-secure-my-site' ),
			'hide_rest_users'     => __( 'Hide the user list from the REST API.', 'baltoro-secure-my-site' ),
			'block_author_scans'  => __( 'Block author scans.', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Send one email by the right route. Returns whether it went out.
	 *
	 * @param string                   $type   Alert type, 'digest' or 'weekly'.
	 * @param array<string,int|string> $fields Clean fields.
	 * @param array<int,array>         $digest Digest items (type 'digest' only).
	 */
	public static function deliver( string $type, array $fields, array $digest ): bool {
		$state = self::state();
		$today = gmdate( 'Y-m-d' );
		if ( $state['day'] !== $today ) {
			$state['day']  = $today;
			$state['sent'] = 0;
		}
		if ( $state['sent'] >= self::DAILY_CAP ) {
			return false;
		}

		$sent  = false;
		$error = '';
		if ( 'site' === Account::channel() ) {
			$mail = self::render( $type, $fields, $digest );
			$sent = (bool) wp_mail( Account::email(), $mail['subject'], $mail['text'] );
			if ( ! $sent ) {
				$error = 'site_mail';
			}
		}
		if ( ! $sent && ( 'ses' === Account::channel() || Account::ses_verified() ) ) {
			$body = array(
				'type'   => $type,
				'fields' => (object) $fields,
			);
			if ( 'digest' === $type ) {
				$body = array(
					'type'   => 'digest',
					'digest' => array_map(
						static function ( $item ) {
							return array(
								'type'   => (string) $item['type'],
								'fields' => (object) $item['fields'],
							);
						},
						$digest
					),
				);
			}
			$reply = Client::request( 'POST', '/v1/mail', $body );
			$sent  = 200 === $reply['status'];
			if ( ! $sent ) {
				$error = 429 === $reply['status'] ? 'cap' : 'service';
			}
		}

		$state          = array_merge( self::state(), array( 'day' => $state['day'] ) );
		$state['sent']  = $state['sent'] + ( $sent ? 1 : 0 );
		$state['error'] = $sent ? '' : $error;
		self::save_state( $state );
		return $sent;
	}

	/**
	 * The email as the site sends it: the same wording as the Worker's
	 * templates, plain text.
	 *
	 * @param string                   $type   Alert type, 'digest' or 'weekly'.
	 * @param array<string,int|string> $fields Clean fields.
	 * @param array<int,array>         $digest Digest items.
	 * @return array{subject:string,text:string}
	 */
	public static function render( string $type, array $fields, array $digest ): array {
		$where  = self::site_label();
		$footer = __( 'You get this because security alerts are on in Baltoro Secure My Site on this site.', 'baltoro-secure-my-site' );
		$manage = Page::url( NotificationsPage::SLUG );

		if ( 'digest' === $type ) {
			/* translators: %s: site address, such as example.com. */
			$subject = sprintf( __( 'Daily security summary for %s', 'baltoro-secure-my-site' ), $where );
			$lines   = array();
			foreach ( $digest as $item ) {
				$line = self::line( (string) ( $item['type'] ?? '' ), (array) ( $item['fields'] ?? array() ) );
				if ( '' !== $line ) {
					$lines[] = '- ' . $line;
				}
			}
			/* translators: %s: site address. */
			$paragraphs = array( sprintf( __( 'What happened on %s in the last day:', 'baltoro-secure-my-site' ), $where ), implode( "\n", $lines ) );
		} elseif ( 'weekly' === $type ) {
			/* translators: %s: site address. */
			$subject = sprintf( __( 'Weekly security report for %s', 'baltoro-secure-my-site' ), $where );
			$scan    = array(
				'clean'   => __( 'No malware found.', 'baltoro-secure-my-site' ),
				'found'   => __( 'Malware found: open the malware scan to review it.', 'baltoro-secure-my-site' ),
				'not_run' => __( 'No malware scan ran this week.', 'baltoro-secure-my-site' ),
			);
			$lines   = array(
				/* translators: %d: security score out of 100. */
				sprintf( __( 'Security score: %d/100', 'baltoro-secure-my-site' ), (int) ( $fields['score'] ?? 0 ) ),
				/* translators: %d: number of blocked attacks. */
				sprintf( __( 'Attacks blocked: %d', 'baltoro-secure-my-site' ), (int) ( $fields['blocked'] ?? 0 ) ),
				/* translators: %s: malware scan result sentence. */
				sprintf( __( 'Malware scan: %s', 'baltoro-secure-my-site' ), $scan[ (string) ( $fields['scan'] ?? '' ) ] ?? $scan['not_run'] ),
			);
			$steps   = self::next_steps();
			$fix     = (string) ( $fields['next_fix'] ?? '' );
			if ( isset( $steps[ $fix ] ) ) {
				/* translators: %s: the next thing to fix. */
				$lines[] = sprintf( __( 'Next step: %s', 'baltoro-secure-my-site' ), $steps[ $fix ] );
			}
			/* translators: %s: site address. */
			$paragraphs = array( sprintf( __( 'This week on %s:', 'baltoro-secure-my-site' ), $where ), implode( "\n", $lines ) );
		} else {
			$subjects   = array(
				/* translators: %s: site address. */
				'malware_found'      => __( 'Malware found on %s', 'baltoro-secure-my-site' ),
				/* translators: %s: site address. */
				'admin_created'      => __( 'New administrator waiting for approval on %s', 'baltoro-secure-my-site' ),
				/* translators: %s: site address. */
				'attack_spike'       => __( 'Attack spike blocked on %s', 'baltoro-secure-my-site' ),
				/* translators: %s: site address. */
				'login_lockouts'     => __( 'Login lockouts on %s', 'baltoro-secure-my-site' ),
				/* translators: %s: site address. */
				'protection_off'     => __( 'A protection was turned off on %s', 'baltoro-secure-my-site' ),
				/* translators: %s: site address. */
				'plugin_deactivated' => __( 'Baltoro Secure My Site was deactivated on %s', 'baltoro-secure-my-site' ),
				/* translators: %s: site address. */
				'vulnerable_found'   => __( 'Known security flaws in plugins or themes on %s', 'baltoro-secure-my-site' ),
			);
			$subject    = sprintf( $subjects[ $type ] ?? '%s', $where );
			$paragraphs = array(
				/* translators: 1: site address, 2: what happened. */
				sprintf( __( 'On %1$s: %2$s', 'baltoro-secure-my-site' ), $where, self::line( $type, $fields ) ),
				'vulnerable_found' === $type
					? __( 'Log in to WordPress and open Baltoro Security > Vulnerabilities to see which ones and what to do.', 'baltoro-secure-my-site' )
					: __( 'If this was not you or someone you trust, log in to WordPress and open the Security menu now.', 'baltoro-secure-my-site' ),
			);
		}

		/* translators: %s: link to the alerts settings page. */
		$paragraphs[] = "--\n" . $footer . "\n" . sprintf( __( 'Change which emails you get: %s', 'baltoro-secure-my-site' ), $manage );
		return array(
			'subject' => self::one_line( $subject, 120 ),
			'text'    => implode( "\n\n", $paragraphs ) . "\n",
		);
	}

	/**
	 * One sentence for an alert, used alone or in the digest.
	 *
	 * @param string              $type   Alert type.
	 * @param array<string,mixed> $fields Fields.
	 */
	public static function line( string $type, array $fields ): string {
		$fields = self::clean( $type, $fields );
		if ( null === $fields ) {
			return '';
		}
		switch ( $type ) {
			case 'malware_found':
				/* translators: %d: number of files. */
				return sprintf( _n( 'The malware scan found %d suspicious file.', 'The malware scan found %d suspicious files.', $fields['count'], 'baltoro-secure-my-site' ), $fields['count'] );
			case 'admin_created':
				/* translators: %s: role key, such as administrator. */
				return sprintf( __( 'A new account with the role "%s" (or a role upgrade) is waiting for your approval or was blocked.', 'baltoro-secure-my-site' ), $fields['role'] );
			case 'attack_spike':
				return sprintf(
					/* translators: 1: number of attacks, 2: number of minutes. */
					_n( '%1$d attack was blocked in %2$d minutes.', '%1$d attacks were blocked in %2$d minutes.', $fields['blocked'], 'baltoro-secure-my-site' ),
					$fields['blocked'],
					$fields['minutes']
				);
			case 'login_lockouts':
				/* translators: %d: number of lockouts. */
				return sprintf( _n( '%d login lockout after failed logins.', '%d login lockouts after failed logins.', $fields['count'], 'baltoro-secure-my-site' ), $fields['count'] );
			case 'protection_off':
				/* translators: %s: settings key of the protection. */
				return sprintf( __( 'The protection "%s" was turned off.', 'baltoro-secure-my-site' ), $fields['key'] );
			case 'plugin_deactivated':
				return __( 'Baltoro Secure My Site was deactivated.', 'baltoro-secure-my-site' );
			case 'vulnerable_found':
				/* translators: %d: number of plugins and themes. */
				$line = sprintf( _n( '%d installed plugin or theme may be affected by a known security flaw.', '%d installed plugins or themes may be affected by known security flaws.', $fields['count'], 'baltoro-secure-my-site' ), $fields['count'] );
				/* translators: %d: number of plugins and themes. */
				return $fields['serious'] > 0 ? $line . ' ' . sprintf( _n( '%d is rated high or critical.', '%d are rated high or critical.', $fields['serious'], 'baltoro-secure-my-site' ), $fields['serious'] ) : $line;
		}
		return '';
	}

	/**
	 * The site's host, as the Worker names it.
	 */
	public static function site_label(): string {
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		return '' === $host ? __( 'your site', 'baltoro-secure-my-site' ) : self::one_line( $host, 80 );
	}

	/**
	 * Text on one line, cut to a length.
	 *
	 * @param string $text Text.
	 * @param int    $max  Characters.
	 */
	private static function one_line( string $text, int $max ): string {
		$text = trim( (string) preg_replace( '/\s+/', ' ', $text ) );
		return function_exists( 'mb_substr' ) ? mb_substr( $text, 0, $max ) : substr( $text, 0, $max );
	}

	/**
	 * Save without autoload, as a network option on multisite.
	 *
	 * @param string              $name  Option name.
	 * @param array<string,mixed> $value Value.
	 */
	private static function put( string $name, array $value ): void {
		if ( is_multisite() ) {
			update_site_option( $name, $value );
			return;
		}
		if ( false === get_option( $name, false ) && add_option( $name, $value, '', false ) ) {
			return;
		}
		update_option( $name, $value, false );
	}

	/**
	 * The email section of the alerts page.
	 */
	public static function render_section(): void {
		echo '<h2 id="swph-email">' . esc_html__( 'Email alerts', 'baltoro-secure-my-site' ) . '</h2>';
		if ( ! Connect::can_manage() ) {
			echo '<p>' . esc_html__( 'Email alerts for this network are managed by the network administrator.', 'baltoro-secure-my-site' ) . '</p>';
			return;
		}
		if ( ! Account::is_connected() ) {
			echo '<p>' . esc_html__( 'Get an email when malware is found, a new admin is waiting for approval, a plugin or theme has a serious known flaw, a protection is switched off or this plugin is deactivated, plus a daily summary and a weekly security report. Email alerts need your site to be connected to BaltoroTech.', 'baltoro-secure-my-site' ) . '</p>';
			echo '<p><a class="button button-primary" data-testid="swph-email-connect" href="' . esc_url( Connect::page_url( NotificationsPage::SLUG ) ) . '">' . esc_html__( 'Connect your site', 'baltoro-secure-my-site' ) . '</a></p>';
			return;
		}
		if ( ! self::ready() ) {
			echo '<p>' . esc_html__( 'Confirm your email address first: we sent a 6-digit code when you connected.', 'baltoro-secure-my-site' ) . '</p>';
			echo '<p><a class="button button-primary" data-testid="swph-email-confirm" href="' . esc_url( Connect::page_url( NotificationsPage::SLUG ) ) . '">' . esc_html__( 'Confirm your email address', 'baltoro-secure-my-site' ) . '</a></p>';
			return;
		}

		$settings = self::settings();
		$state    = self::state();
		$route    = 'site' === Account::channel()
			? __( 'They are sent by your site\'s own email.', 'baltoro-secure-my-site' )
			: __( 'They are sent by BaltoroTech\'s email service, because your site\'s own email did not arrive.', 'baltoro-secure-my-site' );
		/* translators: %s: email address. */
		echo '<p>' . esc_html( sprintf( __( 'Alerts go to %s.', 'baltoro-secure-my-site' ), Account::email() ) ) . ' ' . esc_html( $route ) . ' <a href="' . esc_url( Connect::page_url( NotificationsPage::SLUG ) ) . '">' . esc_html__( 'Change address', 'baltoro-secure-my-site' ) . '</a></p>';
		if ( '' !== $state['error'] ) {
			$errors = array(
				'site_mail' => __( 'The last email could not be sent by your site\'s own email. Check your site\'s mail settings or an SMTP plugin.', 'baltoro-secure-my-site' ),
				'cap'       => __( 'Today\'s limit of alert emails was reached. More alerts go into tomorrow\'s summary.', 'baltoro-secure-my-site' ),
				'service'   => __( 'The last email could not be sent through BaltoroTech. It will try again with the next alert.', 'baltoro-secure-my-site' ),
			);
			echo '<div class="notice notice-warning inline"><p>' . esc_html( $errors[ $state['error'] ] ?? $errors['service'] ) . '</p></div>';
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::SAVE ) . '" />';
		wp_nonce_field( self::SAVE );
		echo '<fieldset>';
		$boxes = array(
			'urgent' => __( 'Urgent alerts at once: malware found, a new admin waiting for approval, a serious known flaw in a plugin or theme, a protection switched off, this plugin deactivated (at most one of each kind an hour)', 'baltoro-secure-my-site' ),
			'digest' => __( 'A daily summary of attacks blocked, login lockouts and repeated alerts, only on days when something happened', 'baltoro-secure-my-site' ),
			'weekly' => __( 'A weekly security report: your score, attacks blocked, the malware scan and the next thing to fix', 'baltoro-secure-my-site' ),
		);
		foreach ( $boxes as $key => $label ) {
			echo '<p><label><input type="checkbox" name="swph_email[' . esc_attr( $key ) . ']" value="1" data-testid="swph-email-' . esc_attr( $key ) . '"' . checked( $settings[ $key ], true, false ) . ' /> ' . esc_html( $label ) . '</label></p>';
		}
		echo '</fieldset>';
		submit_button( __( 'Save email alerts', 'baltoro-secure-my-site' ), 'primary', 'submit', true, array( 'data-testid' => 'swph-email-save' ) );
		echo '</form>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::TEST ) . '" />';
		wp_nonce_field( self::TEST );
		submit_button( __( 'Send this week\'s report now', 'baltoro-secure-my-site' ), 'secondary', 'submit', true, array( 'data-testid' => 'swph-email-test' ) );
		echo '</form>';
	}

	/**
	 * Stop a handler unless the user manages Connect: the settings and the
	 * address are shared by the whole network.
	 */
	private static function guard(): void {
		Page::guard();
		if ( ! Connect::can_manage() ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
	}

	/**
	 * Save the email choices.
	 */
	public static function handle_save(): void {
		self::guard();
		check_admin_referer( self::SAVE );
		$posted = isset( $_POST['swph_email'] ) && is_array( $_POST['swph_email'] ) ? wp_unslash( $_POST['swph_email'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only keys are read, as booleans.
		$values = array();
		foreach ( self::DEFAULTS as $key => $unused ) {
			$values[ $key ] = ! empty( $posted[ $key ] );
		}
		self::save_settings( $values );
		Page::flash( array( 'success' => __( 'Email alerts saved.', 'baltoro-secure-my-site' ) ) );
		wp_safe_redirect( Page::url( NotificationsPage::SLUG ) . '#swph-email' );
		exit;
	}

	/**
	 * Send the weekly report now, as a test.
	 */
	public static function handle_test(): void {
		self::guard();
		check_admin_referer( self::TEST );
		if ( self::ready() && ! get_site_transient( self::THROTTLE . 'test' ) ) {
			set_site_transient( self::THROTTLE . 'test', 1, MINUTE_IN_SECONDS );
			$sent = self::deliver( 'weekly', self::weekly_fields( Checks::all(), time() ), array() );
			Page::flash(
				$sent
					/* translators: %s: email address. */
					? array( 'success' => sprintf( __( 'This week\'s report was sent to %s. It should arrive in a minute or two.', 'baltoro-secure-my-site' ), Account::email() ) )
					: array( 'error' => __( 'The report could not be sent. See the message on this page.', 'baltoro-secure-my-site' ) )
			);
		} else {
			Page::flash( array( 'error' => __( 'Wait a minute before sending another report.', 'baltoro-secure-my-site' ) ) );
		}
		wp_safe_redirect( Page::url( NotificationsPage::SLUG ) . '#swph-email' );
		exit;
	}
}
