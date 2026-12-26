<?php
/**
 * Opt-in updates for firewall rules and malware signatures.
 *
 * @package SWPH
 */

namespace SWPH\Rules;

use SWPH\Admin\Page;
use SWPH\Connect\Account;
use SWPH\Connect\Client;
use SWPH\Firewall\RuleSet;
use SWPH\Malware\Pack;
use SWPH\Module;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * For connected sites (see Connect\Account) whose admin turned it on,
 * fetches the signed free feed twice a day from rules.baltorotech.com,
 * checks its signature and keeps it. Off by default, and no request is made
 * until the site is connected and the box is ticked.
 *
 * The request is signed with the site's Connect key, so the rules server
 * knows which connected site asked; it carries no other site details, and
 * the plugin's own User-Agent replaces WordPress's, which has the site
 * address. The feed's own signature is checked as before.
 *
 * The rules_updates setting stays the admin's switch, but takes effect only
 * while the site is connected. A feed kept from before keeps working until
 * its expires_at. The built-in base rules always run.
 *
 * The free feed has the rules that reached Pro 7 or more days ago, and
 * rules for actively exploited flaws at once.
 */
final class Updates implements Module {

	/**
	 * The feed: Client::RULES plus PATH. Fixed in code, with no filter.
	 */
	const URL  = 'https://rules.baltorotech.com/free/v1/rules.json';
	const PATH = '/free/v1/rules.json';

	const CHANNEL  = 'free';
	const HOOK     = 'swph_rules_pull';
	const SCHEDULE = 'swph_twice_daily';
	const INTERVAL = 12 * HOUR_IN_SECONDS;
	const ACTION   = 'swph_rules_check';

	/**
	 * Options. Network options, so a network pulls once.
	 */
	const FEED  = 'swph_rules_feed';
	const STATE = 'swph_rules_state';

	/**
	 * Seconds between two "Check now" pulls.
	 */
	const MANUAL_GAP = 60;

	/**
	 * Days without a new feed before the Firewall page warns.
	 */
	const STALE_DAYS = 3;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		add_filter( 'cron_schedules', array( __CLASS__, 'schedules' ) ); // phpcs:ignore WordPress.WP.CronInterval.ChangeDetected -- Twelve hours.
		add_action( self::HOOK, array( __CLASS__, 'scheduled' ) );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'check_now' ) );
		add_action( 'init', array( __CLASS__, 'sync_schedule' ) );
	}

	/**
	 * Setting default: off until the admin opts in.
	 *
	 * @param array $defaults Defaults.
	 * @return array
	 */
	public static function defaults( array $defaults ): array {
		$defaults['rules_updates'] = false;
		return $defaults;
	}

	/**
	 * Whether the admin opted in.
	 */
	public static function enabled(): bool {
		return (bool) Settings::get( 'rules_updates', false );
	}

	/**
	 * Whether the site is connected, which rule updates need.
	 */
	public static function connected(): bool {
		return Account::is_connected();
	}

	/**
	 * Whether updates are on and can run: opted in and connected.
	 */
	public static function active(): bool {
		return self::enabled() && self::connected();
	}

	/**
	 * Turn updates on or off. While they are off no downloaded rule runs
	 * (RuleSet checks enabled()). The last feed is kept, so opting in again
	 * brings back its rules at once if it hasn't expired, and the stored
	 * serials keep refusing older feeds. Reset settings has the same effect.
	 *
	 * @param bool $on On.
	 */
	public static function set_enabled( bool $on ): void {
		Settings::set( 'rules_updates', $on );
		if ( ! $on ) {
			self::unschedule();
			return;
		}
		$feed = self::feed();
		if ( array() !== $feed ) {
			$expires = strtotime( (string) ( $feed['expires_at'] ?? '' ) );
			if ( false !== $expires && $expires > time() ) {
				RuleSet::save_source( self::CHANNEL, self::of_kind( $feed, 'firewall' ) );
			} else {
				self::forget();
			}
		}
	}

	/**
	 * Add the twelve-hour interval.
	 *
	 * @param mixed $schedules Cron schedules.
	 * @return mixed
	 */
	public static function schedules( $schedules ) {
		if ( is_array( $schedules ) ) {
			$schedules[ self::SCHEDULE ] = array(
				'interval' => self::INTERVAL,
				// Cron can ask for schedules before init (other plugins schedule
				// events on plugins_loaded), when translations can't load yet.
				'display'  => did_action( 'init' ) ? __( 'Twice a day', 'baltoro-secure-my-site' ) : 'Twice a day',
			);
		}
		return $schedules;
	}

	/**
	 * Keep the schedule in step with the setting, on the main site only. The
	 * first pull is at a random time, so sites don't all call at once.
	 */
	public static function sync_schedule(): void {
		if ( is_multisite() && ! is_main_site() ) {
			return;
		}
		$next = wp_next_scheduled( self::HOOK );
		if ( self::enabled() && ! $next ) {
			wp_schedule_event( time() + wp_rand( 60, HOUR_IN_SECONDS ), self::SCHEDULE, self::HOOK );
		} elseif ( ! self::enabled() && $next ) {
			self::unschedule();
		}
	}

	/**
	 * Remove the schedule (deactivation, opt-out).
	 */
	public static function unschedule(): void {
		wp_clear_scheduled_hook( self::HOOK );
	}

	/**
	 * The cron run. After failures it waits longer between tries, up to a day.
	 */
	public static function scheduled(): void {
		if ( ! self::enabled() ) {
			return;
		}
		if ( ! self::connected() ) {
			self::expire();
			return;
		}
		$state = self::state();
		$fails = (int) ( $state['fails'] ?? 0 );
		if ( $fails > 1 ) {
			$wait = min( self::INTERVAL * ( 2 ** ( $fails - 1 ) ), DAY_IN_SECONDS );
			if ( time() < (int) ( $state['attempt_at'] ?? 0 ) + $wait - 60 ) {
				return;
			}
		}
		self::pull();
	}

	/**
	 * "Check now" on the Firewall page.
	 */
	public static function check_now(): void {
		Page::guard();
		check_admin_referer( self::ACTION );
		$done = 'off';
		if ( self::enabled() && ! self::connected() ) {
			$done = 'not_connected';
		} elseif ( self::enabled() ) {
			$state = self::state();
			$done  = 'wait';
			if ( time() >= (int) ( $state['manual_at'] ?? 0 ) + self::MANUAL_GAP ) {
				$state['manual_at'] = time();
				self::save_state( $state );
				$done = self::pull();
			}
		}
		Page::flash( 'ok' === $done ? array( 'success' => self::describe( $done ) ) : array( 'error' => self::describe( $done ) ) );
		wp_safe_redirect( Page::url( Page::FIREWALL ) );
		exit;
	}

	/**
	 * Fetch, verify and keep the feed. Returns "ok" or an error code. On any
	 * error the rules already kept stay in force.
	 */
	public static function pull(): string {
		$state               = self::state();
		$state['attempt_at'] = time();

		if ( RuleSet::feeds_off() ) {
			return self::record( $state, 'switched_off', 0 );
		}
		// Not a failure to back off from: nothing was asked.
		if ( ! self::connected() ) {
			return 'not_connected';
		}

		$response = Client::request( 'GET', self::PATH, null, 10, true, Client::RULES );
		if ( 0 === $response['status'] ) {
			return self::record( $state, 'fetch_failed', 0 );
		}
		if ( 200 !== $response['status'] ) {
			return self::record( $state, 'http_status', $response['status'] );
		}
		return self::accept( $response['raw'], $state, $response['status'] );
	}

	/**
	 * Forget a kept feed once its expires_at has passed. Run by the schedule
	 * while the site is not connected, so a feed fetched earlier keeps
	 * working until then and no longer.
	 *
	 * @return bool Whether the feed was forgotten.
	 */
	public static function expire(): bool {
		$feed = self::feed();
		if ( array() === $feed ) {
			return false;
		}
		$expires = strtotime( (string) ( $feed['expires_at'] ?? '' ) );
		if ( false !== $expires && $expires > time() ) {
			return false;
		}
		self::forget();
		return true;
	}

	/**
	 * Verify a downloaded feed and keep it.
	 *
	 * @param string              $raw    The file.
	 * @param array<string,mixed> $state  Pull state.
	 * @param int                 $status HTTP status.
	 */
	public static function accept( string $raw, array $state, int $status ): string {
		$result = Feed::verify( $raw, self::CHANNEL, Keys::trusted(), $state, time(), Keys::rotation() );
		if ( ! $result['ok'] ) {
			return self::record( $state, $result['code'], $status );
		}
		$payload = $result['payload'];
		// Nothing new, unless an earlier check kept the feed but stopped before it
		// noted the serial and the retired keys. accepted_at stays, so a feed that
		// stops changing still counts as stale.
		if ( self::feed() === $payload
			&& (int) ( ( $state['serials'] ?? array() )[ $result['key'] ] ?? 0 ) === $payload['serial']
			&& array() === array_diff( $result['revoke'], (array) ( $state['revoked'] ?? array() ) ) ) {
			return self::record( $state, 'ok', $status );
		}
		self::put( self::FEED, $payload );
		if ( self::feed() !== $payload ) {
			return self::record( $state, 'store_failed', $status );
		}
		$state['refused'] = RuleSet::save_source( self::CHANNEL, self::of_kind( $payload, 'firewall' ) );

		$state['serials']                   = (array) ( $state['serials'] ?? array() );
		$state['serials'][ $result['key'] ] = (int) $payload['serial'];
		$state['revoked']                   = array_values( array_unique( array_merge( (array) ( $state['revoked'] ?? array() ), $result['revoke'] ) ) );
		$state['accepted_at']               = time();

		/**
		 * Fires after a new free feed is verified and kept.
		 *
		 * @param array<string,mixed> $payload The verified payload.
		 */
		do_action( 'swph_rules_updated', $payload );
		return self::record( $state, 'ok', $status );
	}

	/**
	 * Verified rules of one kind from the kept feed.
	 *
	 * @param string $kind "firewall", "malware" (with those in the pack) or
	 *                     Pack::KIND for the pack itself.
	 * @return array<int,array<string,mixed>>
	 */
	public static function rules( string $kind ): array {
		if ( ! self::enabled() || RuleSet::feeds_off() ) {
			return array();
		}
		$feed = self::feed();
		if ( ! self::connected() ) {
			$expires = strtotime( (string) ( $feed['expires_at'] ?? '' ) );
			if ( false === $expires || $expires <= time() ) {
				return array();
			}
		}
		$rules = self::of_kind( $feed, $kind );
		return 'malware' === $kind ? array_merge( $rules, Pack::rules( self::of_kind( $feed, Pack::KIND ) ) ) : $rules;
	}

	/**
	 * Rules of one kind in a payload.
	 *
	 * @param array<string,mixed> $payload Payload.
	 * @param string              $kind    Kind.
	 * @return array<int,array<string,mixed>>
	 */
	private static function of_kind( array $payload, string $kind ): array {
		$out = array();
		foreach ( (array) ( $payload['rules'] ?? array() ) as $rule ) {
			if ( is_array( $rule ) && ( $rule['kind'] ?? '' ) === $kind ) {
				$out[] = $rule;
			}
		}
		return $out;
	}

	/**
	 * The kept feed payload, or [].
	 *
	 * @return array<string,mixed>
	 */
	public static function feed(): array {
		$feed = get_site_option( self::FEED, array() );
		return is_array( $feed ) ? $feed : array();
	}

	/**
	 * Pull state: serials, revoked, accepted_at, attempt_at, manual_at, fails, error, status, refused.
	 *
	 * @return array<string,mixed>
	 */
	public static function state(): array {
		$state = get_site_option( self::STATE, array() );
		return is_array( $state ) ? $state : array();
	}

	/**
	 * Save the pull state.
	 *
	 * @param array<string,mixed> $state State.
	 */
	public static function save_state( array $state ): void {
		self::put( self::STATE, $state );
	}

	/**
	 * Forget the feed and its rules. The serials stay, so an old feed can't
	 * be replayed after the admin opts in again.
	 */
	public static function forget(): void {
		delete_site_option( self::FEED );
		RuleSet::clear_source( self::CHANNEL );
	}

	/**
	 * Days since a feed was last accepted, or null if never.
	 */
	public static function age_days(): ?int {
		$at = (int) ( self::state()['accepted_at'] ?? 0 );
		return $at > 0 ? (int) floor( ( time() - $at ) / DAY_IN_SECONDS ) : null;
	}
	/**
	 * What to tell the owner is wrong with the updates, or ''. A feed that has
	 * stopped changing is a problem even when every check goes well.
	 */
	public static function problem(): string {
		$state = self::state();
		$age   = self::age_days();
		$error = (string) ( $state['error'] ?? '' );
		if ( '' !== $error ) {
			return self::describe( $error );
		}
		if ( null !== $age && $age >= self::STALE_DAYS ) {
			/* translators: %d: number of days. */
			return sprintf( _n( 'No new rules have arrived for %d day. The rules this site has keep working.', 'No new rules have arrived for %d days. The rules this site has keep working.', $age, 'baltoro-secure-my-site' ), $age );
		}
		return '';
	}


	/**
	 * Save how the pull went: a fixed code and the HTTP status, never
	 * anything the server sent.
	 *
	 * @param array<string,mixed> $state  State.
	 * @param string              $code   Result code.
	 * @param int                 $status HTTP status, or 0.
	 */
	private static function record( array $state, string $code, int $status ): string {
		$state['error']  = 'ok' === $code ? '' : $code;
		$state['status'] = $status;
		$state['fails']  = 'ok' === $code ? 0 : (int) ( $state['fails'] ?? 0 ) + 1;
		self::save_state( $state );
		return $code;
	}

	/**
	 * A sentence for a result code.
	 *
	 * @param string $code Code.
	 */
	public static function describe( string $code ): string {
		$text = array(
			'ok'            => __( 'Rules and signatures are up to date.', 'baltoro-secure-my-site' ),
			'off'           => __( 'Rule updates are off.', 'baltoro-secure-my-site' ),
			'not_connected' => __( 'Connect your site to get rule and signature updates.', 'baltoro-secure-my-site' ),
			'wait'          => __( 'Updates were checked less than a minute ago. Try again shortly.', 'baltoro-secure-my-site' ),
			'switched_off'  => __( 'Rule updates are switched off in wp-config.php (SWPH_DISABLE_REMOTE_RULES).', 'baltoro-secure-my-site' ),
			'fetch_failed'  => __( 'This site could not reach the rules server.', 'baltoro-secure-my-site' ),
			'http_status'   => __( 'The rules server did not send the rules.', 'baltoro-secure-my-site' ),
			'too_big'       => __( 'The rules file was larger than allowed, so it was ignored.', 'baltoro-secure-my-site' ),
			'bad_signature' => __( 'The rules file was not signed by BaltoroTech, so it was ignored.', 'baltoro-secure-my-site' ),
			'unknown_key'   => __( 'The rules file was signed with a key this version does not know. Update the plugin.', 'baltoro-secure-my-site' ),
			'revoked_key'   => __( 'The rules file was signed with a retired key, so it was ignored.', 'baltoro-secure-my-site' ),
			'rollback'      => __( 'The rules file was older than the rules this site has, so it was ignored.', 'baltoro-secure-my-site' ),
			'expired'       => __( 'The rules file was out of date, so it was ignored.', 'baltoro-secure-my-site' ),
			'from_future'   => __( 'The rules file was dated in the future. Check the server clock.', 'baltoro-secure-my-site' ),
			'store_failed'  => __( 'The database could not save the rules.', 'baltoro-secure-my-site' ),
		);
		return $text[ $code ] ?? __( 'The rules file could not be read, so it was ignored.', 'baltoro-secure-my-site' );
	}

	/**
	 * Save a network option without autoload.
	 *
	 * @param string $name  Option.
	 * @param mixed  $value Value.
	 */
	private static function put( string $name, $value ): void {
		if ( is_multisite() ) {
			update_site_option( $name, $value );
			return;
		}
		if ( false === get_option( $name ) ) {
			add_option( $name, $value, '', false );
			return;
		}
		update_option( $name, $value, false );
	}
}
