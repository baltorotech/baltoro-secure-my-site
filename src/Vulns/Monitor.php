<?php
/**
 * Alerts for installed plugins and themes with known security flaws.
 *
 * @package SWPH
 */

namespace SWPH\Vulns;

use SWPH\Admin\Page;
use SWPH\Alerts\Events;
use SWPH\Connect\Account;
use SWPH\Connect\Client;
use SWPH\Firewall\RuleSet;
use SWPH\Module;
use SWPH\Rules\Keys;
use SWPH\Rules\Updates;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * For connected sites (see Connect\Account) whose admin turned it on, downloads
 * the signed list of known flaws once a day from rules.baltorotech.com and
 * compares it with what is installed, on this site. The request is for the
 * whole list, so it says nothing about which plugins the site has.
 *
 * Only the entries for installed plugins and themes are kept. They are compared
 * with the installed versions each time they are shown, so an alert goes away
 * as soon as the plugin is updated or deleted.
 */
final class Monitor implements Module {

	/**
	 * The list: Client::RULES plus PATH. Fixed in code, with no filter.
	 */
	const PATH = '/free/v1/vulns.json';

	const SETTING = 'vuln_alerts';
	const HOOK    = 'swph_vulns_pull';
	const SOON    = 'swph_vulns_soon';

	/**
	 * Form actions, each also its nonce.
	 */
	const SWITCH_ACTION = 'swph_vulns_switch';
	const CHECK_ACTION  = 'swph_vulns_check';
	const HIDE_ACTION   = 'swph_vulns_hide';

	/**
	 * Network options, not autoloaded. KEPT: entries for installed plugins and
	 * themes. STATE: how downloads went, what was alerted and what is hidden.
	 */
	const KEPT  = 'swph_vulns';
	const STATE = 'swph_vulns_state';

	/**
	 * Days without a new list before the page and the score say so.
	 */
	const STALE_DAYS = 4;

	/**
	 * Seconds between two "Check now" downloads.
	 */
	const MANUAL_GAP = 60;

	/**
	 * Most entries kept for one plugin or theme.
	 */
	const MAX_ENTRIES = 500;

	/**
	 * What installed() found, for this request.
	 *
	 * @var array<string,array<string,mixed>>|null
	 */
	private static $installed = null;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		add_action( self::HOOK, array( __CLASS__, 'scheduled' ) );
		add_filter( 'swph_reset_kept_settings', array( __CLASS__, 'kept_on_reset' ) );
		add_action( 'swph_settings_reset', array( __CLASS__, 'on_reset' ) );
		add_action( self::SOON, array( __CLASS__, 'scheduled' ) );
		add_action( 'init', array( __CLASS__, 'sync_schedule' ) );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'installed_something' ), 20, 2 );
		add_action( 'admin_post_' . self::SWITCH_ACTION, array( __CLASS__, 'handle_switch' ) );
		add_action( 'admin_post_' . self::CHECK_ACTION, array( __CLASS__, 'handle_check' ) );
		add_action( 'admin_post_' . self::HIDE_ACTION, array( __CLASS__, 'handle_hide' ) );
	}

	/**
	 * Setting default: off until the admin opts in.
	 *
	 * @param array $defaults Defaults.
	 * @return array
	 */
	public static function defaults( array $defaults ): array {
		$defaults[ self::SETTING ] = false;
		return $defaults;
	}

	/**
	 * Whether the feature may run on this site at all. SWPH_DISABLE_VULNS and
	 * SWPH_DISABLE_REMOTE_RULES in wp-config.php switch it off. On multisite it
	 * runs for the network, or on the main site when activated per site.
	 */
	public static function allowed(): bool {
		return Settings::module_enabled( 'vulns' ) && ! RuleSet::feeds_off() && ( ! is_multisite() || Settings::is_network() || is_main_site() );
	}

	/**
	 * Who may see the flaws and change the alerts. Plugins and themes belong to
	 * the whole network, so on multisite only a super admin.
	 */
	public static function capability(): string {
		return is_multisite() ? 'manage_network_options' : Page::capability();
	}

	/**
	 * Whether this request may see or change it from shared screens (the setup
	 * screen, one-click fixes, the score), as in Malware\Scan::visible().
	 */
	public static function visible(): bool {
		if ( ! self::allowed() ) {
			return false;
		}
		if ( ! is_multisite() || Settings::is_network() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return true;
		}
		return current_user_can( self::capability() );
	}

	/**
	 * Whether the admin turned it on.
	 */
	public static function enabled(): bool {
		return self::allowed() && (bool) Settings::get( self::SETTING, false );
	}

	/**
	 * Whether it is on and can download: turned on and connected.
	 */
	public static function active(): bool {
		return self::enabled() && Account::is_connected();
	}

	/**
	 * Turn it on or off. Off forgets the kept entries at once; the issue time of
	 * the last list stays, so an older list is still refused later.
	 *
	 * @param bool $on On.
	 */
	public static function set_enabled( bool $on ): void {
		Settings::set( self::SETTING, $on );
		if ( ! $on ) {
			self::forget();
		}
		self::sync_schedule();
	}

	/**
	 * On multisite, "Reset settings" by someone who is not a super admin leaves
	 * the alerts as they are.
	 *
	 * @param mixed $kept Settings the reset keeps.
	 * @return array<string,mixed>
	 */
	public static function kept_on_reset( $kept ): array {
		$kept = (array) $kept;
		if ( is_multisite() && self::enabled() && ! current_user_can( self::capability() ) ) {
			$kept[ self::SETTING ] = true;
		}
		return $kept;
	}

	/**
	 * After a reset that turned the alerts off. A reset on another site of the
	 * network changes nothing here: the entries belong to the main site.
	 */
	public static function on_reset(): void {
		if ( self::allowed() && ! self::enabled() ) {
			self::forget();
		}
	}

	/**
	 * Forget the kept entries (turned off, or all settings reset).
	 */
	public static function forget(): void {
		delete_site_option( self::KEPT );
		$state = self::state();
		if ( array() !== $state ) {
			unset( $state['accepted_at'], $state['alerted'], $state['error'], $state['fails'] );
			self::put( self::STATE, $state );
		}
	}

	/**
	 * Keep the schedule in step with the setting, on the main site only. The
	 * first download is at a random time, so sites don't all call at once.
	 */
	public static function sync_schedule(): void {
		if ( is_multisite() && ! is_main_site() ) {
			return;
		}
		$next = wp_next_scheduled( self::HOOK );
		if ( self::enabled() && ! $next ) {
			wp_schedule_event( time() + wp_rand( HOUR_IN_SECONDS, DAY_IN_SECONDS ), 'daily', self::HOOK );
		} elseif ( ! self::enabled() && $next ) {
			self::unschedule();
		}
	}

	/**
	 * Remove the schedule (deactivation, opt-out).
	 */
	public static function unschedule(): void {
		wp_clear_scheduled_hook( self::HOOK );
		wp_clear_scheduled_hook( self::SOON );
	}

	/**
	 * A plugin or theme was installed: look it up within a few minutes, not
	 * tomorrow. An update needs no download, as its entries are already kept.
	 *
	 * @param mixed $upgrader Upgrader.
	 * @param mixed $extra    What it did.
	 */
	public static function installed_something( $upgrader, $extra ): void {
		if ( ! is_array( $extra ) || 'install' !== ( $extra['action'] ?? '' ) || ! in_array( $extra['type'] ?? '', array( 'plugin', 'theme' ), true ) || ! self::active() ) {
			return;
		}
		if ( ! wp_next_scheduled( self::SOON ) ) {
			wp_schedule_single_event( time() + 2 * MINUTE_IN_SECONDS, self::SOON );
		}
	}

	/**
	 * The cron run. After failures it tries again once a day like any other run.
	 */
	public static function scheduled(): void {
		if ( self::active() && ( ! is_multisite() || is_main_site() ) ) {
			self::pull();
		}
	}

	/**
	 * Download the list, check it, keep the entries that matter here and alert
	 * about new ones. Returns "ok" or an error code. On any error what is kept
	 * stays.
	 */
	public static function pull(): string {
		if ( ! self::active() ) {
			return 'off';
		}
		$response = Client::request( 'GET', self::PATH, null, 30, true, Client::RULES, ListFile::MAX_BYTES + 1 );
		if ( 200 !== $response['status'] ) {
			return self::record( 0 === $response['status'] ? 'fetch_failed' : 'http_status' );
		}
		return self::accept( $response['raw'] );
	}

	/**
	 * Check a downloaded list and keep what matters here.
	 *
	 * @param string $raw The file.
	 */
	public static function accept( string $raw ): string {
		$state = self::state();
		// A key retired by the rule feed is retired here too.
		$state['revoked'] = array_values( array_unique( array_merge( (array) ( $state['revoked'] ?? array() ), (array) ( Updates::state()['revoked'] ?? array() ) ) ) );

		$result = ListFile::verify( $raw, Keys::trusted(), $state, time(), Keys::rotation() );
		if ( ! $result['ok'] ) {
			return self::record( $result['code'] );
		}
		$list            = $result['payload'];
		$kept            = array(
			'issued_at'  => (int) $list['issued_at'],
			'expires_at' => (int) $list['expires_at'],
			'entries'    => array(),
		);
		self::$installed = null;
		foreach ( self::installed() as $id => $item ) {
			$lines = $list[ $item['type'] . 's' ][ $item['slug'] ] ?? array();
			$lines = is_array( $lines ) ? array_slice( $lines, 0, self::MAX_ENTRIES ) : array();
			// Kept even when empty: it means "looked up, nothing known".
			$kept['entries'][ $id ] = array_values(
				array_filter(
					$lines,
					static function ( $line ) {
						return null !== Entry::parse( $line );
					}
				)
			);
		}
		unset( $list );
		self::put( self::KEPT, $kept );

		$state['serials']                   = (array) ( $state['serials'] ?? array() );
		$state['serials'][ $result['key'] ] = $kept['issued_at'];
		$state['revoked']                   = array_values( array_unique( array_merge( $state['revoked'], $result['revoke'] ) ) );
		$state['accepted_at']               = time();
		if ( array() !== $result['revoke'] ) {
			// And a key retired here is retired for the rule feed.
			$rules            = Updates::state();
			$rules['revoked'] = array_values( array_unique( array_merge( (array) ( $rules['revoked'] ?? array() ), $result['revoke'] ) ) );
			update_site_option( Updates::STATE, $rules );
		}
		self::put( self::STATE, $state );
		self::alert();
		return self::record( 'ok' );
	}

	/**
	 * Send one alert about flaws not alerted before, or that became more serious
	 * since (scores often arrive days after the flaw). What was alerted and is
	 * gone is forgotten, so it is alerted again if it comes back.
	 */
	private static function alert(): void {
		$state   = self::state();
		$before  = (array) ( $state['alerted'] ?? array() );
		$now     = array();
		$items   = 0;
		$serious = 0;
		foreach ( self::open() as $id => $item ) {
			$new = false;
			$bad = false;
			foreach ( $item['flaws'] as $flaw ) {
				$key         = $id . '/' . $flaw['cve'];
				$now[ $key ] = self::level( $flaw );
				if ( $now[ $key ] > (int) ( $before[ $key ] ?? -1 ) ) {
					$new = true;
					$bad = $bad || Entry::serious( $flaw );
				}
			}
			$items   += $new ? 1 : 0;
			$serious += $bad ? 1 : 0;
		}
		$state['alerted'] = $now;
		self::put( self::STATE, $state );
		if ( $items > 0 ) {
			Events::emit(
				'vulnerable_found',
				array(
					'count'   => $items,
					'serious' => $serious,
				)
			);
		}
	}

	/**
	 * How urgent a flaw is: 2 used in attacks, 1 high or critical, 0 the rest.
	 *
	 * @param array<string,mixed> $flaw Entry.
	 */
	private static function level( array $flaw ): int {
		return $flaw['exploited'] ? 2 : (int) Entry::serious( $flaw );
	}

	/**
	 * Installed plugins and themes that may be affected, the worst first.
	 *
	 * @param bool $hidden List the flaws marked as not a problem instead.
	 * @return array<string,array{type:string,slug:string,name:string,version:string,file:string,active:bool,update:string,safe:bool,flaws:array<int,array<string,mixed>>}>
	 */
	public static function open( bool $hidden = false ): array {
		if ( ! self::enabled() ) {
			return array();
		}
		$entries = (array) ( self::kept()['entries'] ?? array() );
		$hide    = self::hidden();
		$out     = array();
		if ( array() === array_filter( $entries ) ) {
			return $out;
		}
		foreach ( self::installed() as $id => $item ) {
			$flaws        = array();
			$item['safe'] = '' !== $item['update'];
			foreach ( (array) ( $entries[ $id ] ?? array() ) as $line ) {
				$entry = Entry::parse( $line );
				if ( null === $entry ) {
					continue;
				}
				// A hidden flaw comes back once it is used in attacks.
				$is_hidden = self::level( $entry ) < 2 ? isset( $hide[ $id . '/' . $entry['cve'] ] ) : 2 === ( $hide[ $id . '/' . $entry['cve'] ] ?? 0 );
				if ( Entry::affects( $entry, $item['version'] ) && $is_hidden === $hidden ) {
					$flaws[ $entry['cve'] ] = $entry;
				}
				if ( '' !== $item['update'] && Entry::affects( $entry, $item['update'] ) ) {
					$item['safe'] = false;
				}
			}
			if ( array() === $flaws ) {
				continue;
			}
			uasort(
				$flaws,
				static function ( $a, $b ) {
					return array( $b['exploited'], $b['score'], $b['cve'] ) <=> array( $a['exploited'], $a['score'], $a['cve'] );
				}
			);
			$item['flaws'] = array_values( $flaws );
			$out[ $id ]    = $item;
		}
		uasort(
			$out,
			static function ( $a, $b ) {
				return array( $b['flaws'][0]['exploited'], $b['flaws'][0]['score'], $a['name'] ) <=> array( $a['flaws'][0]['exploited'], $a['flaws'][0]['score'], $b['name'] );
			}
		);
		return $out;
	}

	/**
	 * Everything installed, active or not: an inactive plugin's files can often
	 * still be reached from outside. On multisite everything counts as active,
	 * because another site of the network may use it. "slug" is '' when there is
	 * nothing to look it up by.
	 *
	 * @return array<string,array{type:string,slug:string,name:string,version:string,file:string,active:bool,update:string}>
	 */
	public static function installed(): array {
		if ( null !== self::$installed ) {
			return self::$installed;
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out     = array();
		$updates = get_site_transient( 'update_plugins' );
		foreach ( (array) get_plugins() as $file => $data ) {
			$file                     = (string) $file;
			$update                   = self::update_of( $updates, $file );
			$slug                     = self::slug_of( $file, $update );
			$out[ 'plugin/' . $file ] = array(
				'type'    => 'plugin',
				'slug'    => $slug,
				'name'    => wp_strip_all_tags( (string) ( $data['Name'] ?? $file ) ),
				'version' => (string) ( $data['Version'] ?? '' ),
				'file'    => $file,
				'active'  => is_multisite() || is_plugin_active( $file ),
				'update'  => $update['version'],
			);
		}
		$updates = get_site_transient( 'update_themes' );
		$current = array( (string) get_stylesheet(), (string) get_template() );
		foreach ( (array) wp_get_themes() as $slug => $theme ) {
			$slug                    = (string) $slug;
			$out[ 'theme/' . $slug ] = array(
				'type'    => 'theme',
				'slug'    => strtolower( basename( $slug ) ),
				'name'    => wp_strip_all_tags( (string) $theme->get( 'Name' ) ),
				'version' => (string) $theme->get( 'Version' ),
				'file'    => $slug,
				'active'  => is_multisite() || in_array( $slug, $current, true ),
				'update'  => self::update_of( $updates, $slug )['version'],
			);
		}
		self::$installed = $out;
		return $out;
	}

	/**
	 * What WordPress's own update check says about a plugin or theme.
	 *
	 * @param mixed  $updates The update_plugins or update_themes site transient.
	 * @param string $key     Plugin file or theme folder.
	 * @return array{version:string,slug:string} Offered version ('' if none), and slug if WordPress.org knows it.
	 */
	private static function update_of( $updates, string $key ): array {
		$offered = is_object( $updates ) && is_array( $updates->response ?? null ) ? ( $updates->response[ $key ] ?? null ) : null;
		$known   = null === $offered && is_object( $updates ) && is_array( $updates->no_update ?? null ) ? ( $updates->no_update[ $key ] ?? null ) : $offered;
		$offered = (array) $offered;
		$known   = (array) $known;
		$from    = is_string( $known['id'] ?? null ) ? $known['id'] : '';
		return array(
			'version' => is_string( $offered['new_version'] ?? null ) ? $offered['new_version'] : '',
			'slug'    => 0 === strpos( $from, 'w.org/plugins/' ) ? strtolower( trim( substr( $from, 14 ), '/' ) ) : '',
		);
	}

	/**
	 * The slug a plugin is listed under: WordPress.org's when it knows the
	 * plugin, else its folder. A single file has no folder, and its name is too
	 * weak a match to alert on.
	 *
	 * @param string               $file   Plugin file.
	 * @param array<string,string> $update From update_of().
	 */
	private static function slug_of( string $file, array $update ): string {
		if ( '' !== $update['slug'] ) {
			return $update['slug'];
		}
		return false === strpos( $file, '/' ) ? '' : strtolower( dirname( $file ) );
	}

	/**
	 * Names of installed plugins and themes the kept list was not compared
	 * with, because they arrived after it.
	 *
	 * @return string[]
	 */
	public static function not_checked(): array {
		$entries = (array) ( self::kept()['entries'] ?? array() );
		$out     = array();
		foreach ( self::installed() as $id => $item ) {
			if ( self::can_compare( $item ) && ! array_key_exists( $id, $entries ) ) {
				$out[] = $item['name'];
			}
		}
		return $out;
	}

	/**
	 * Names of installed plugins and themes that can't be compared with any
	 * list: no version number, or a single file with no name to look up.
	 *
	 * @return string[]
	 */
	public static function not_comparable(): array {
		return array_column(
			array_filter(
				self::installed(),
				static function ( $item ) {
					return ! self::can_compare( $item );
				}
			),
			'name'
		);
	}

	/**
	 * Whether a plugin or theme has a slug and a version to compare.
	 *
	 * @param array<string,mixed> $item Item from installed().
	 */
	private static function can_compare( array $item ): bool {
		return '' !== $item['slug'] && 1 === preg_match( '/^\d/', Entry::normal( $item['version'] ) );
	}

	/**
	 * How many installed plugins and themes were compared with the kept list.
	 */
	public static function compared(): int {
		return count( self::installed() ) - count( self::not_checked() ) - count( self::not_comparable() );
	}

	/**
	 * How it stands: "off", "waiting" (no list yet), "found", "stale",
	 * "partial" (something was installed since the last list) or "clean".
	 */
	public static function status(): string {
		if ( ! self::enabled() ) {
			return 'off';
		}
		if ( array() === self::kept() ) {
			return 'waiting';
		}
		if ( array() !== self::open() ) {
			return 'found';
		}
		if ( self::stale() ) {
			return 'stale';
		}
		return array() === self::not_checked() ? 'clean' : 'partial';
	}

	/**
	 * Whether the kept list is too old to trust a "nothing found".
	 */
	public static function stale(): bool {
		return (int) ( self::kept()['issued_at'] ?? 0 ) < time() - self::STALE_DAYS * DAY_IN_SECONDS;
	}

	/**
	 * The kept entries, or [].
	 *
	 * @return array<string,mixed>
	 */
	public static function kept(): array {
		$kept = get_site_option( self::KEPT, array() );
		return is_array( $kept ) ? $kept : array();
	}

	/**
	 * State: serials, revoked, accepted_at, manual_at, error, fails, alerted, hidden.
	 *
	 * @return array<string,mixed>
	 */
	public static function state(): array {
		$state = get_site_option( self::STATE, array() );
		return is_array( $state ) ? $state : array();
	}

	/**
	 * Flaws the owner marked as not a problem here, "plugin/file/CVE-…", and how
	 * urgent each was then (see level()).
	 *
	 * @return array<string,int>
	 */
	public static function hidden(): array {
		return array_filter( (array) ( self::state()['hidden'] ?? array() ), 'is_int' );
	}

	/**
	 * Mark a flaw as not a problem here, or list it again.
	 *
	 * @param string $id   Item id, such as "plugin/akismet/akismet.php".
	 * @param string $cve  CVE number.
	 * @param bool   $hide Hide.
	 * @return bool Whether such a flaw is listed.
	 */
	public static function hide( string $id, string $cve, bool $hide ): bool {
		$found = null;
		foreach ( self::open( ! $hide )[ $id ]['flaws'] ?? array() as $flaw ) {
			$found = $flaw['cve'] === $cve ? $flaw : $found;
		}
		if ( null === $found ) {
			return false;
		}
		$state           = self::state();
		$key             = $id . '/' . $cve;
		$state['hidden'] = self::hidden();
		if ( $hide ) {
			$state['hidden'][ $key ] = self::level( $found );
		} else {
			unset( $state['hidden'][ $key ] );
			// The owner is looking at it, so there is nothing to alert about.
			$state['alerted']         = (array) ( $state['alerted'] ?? array() );
			$state['alerted'][ $key ] = self::level( $found );
		}
		self::put( self::STATE, $state );
		return true;
	}

	/**
	 * Stop anyone who may not change the alerts.
	 */
	private static function guard(): void {
		if ( ! current_user_can( self::capability() ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
	}

	/**
	 * Turn alerts on or off. Turning them on checks at once.
	 */
	public static function handle_switch(): void {
		self::guard();
		check_admin_referer( self::SWITCH_ACTION );
		$on = ! empty( $_POST['on'] );
		if ( ! self::allowed() || ( $on && ! Account::is_connected() ) ) {
			self::back( array( 'error' => self::describe( 'not_connected' ) ) );
		}
		self::set_enabled( $on );
		if ( ! $on ) {
			self::back( array( 'success' => __( 'Alerts for known flaws are off, and the downloaded list was deleted.', 'baltoro-secure-my-site' ) ) );
		}
		self::back_with( self::pull() );
	}

	/**
	 * "Check now".
	 */
	public static function handle_check(): void {
		self::guard();
		check_admin_referer( self::CHECK_ACTION );
		if ( ! self::active() ) {
			self::back( array( 'error' => self::describe( 'not_connected' ) ) );
		}
		$state = self::state();
		if ( time() < (int) ( $state['manual_at'] ?? 0 ) + self::MANUAL_GAP ) {
			self::back( array( 'error' => self::describe( 'wait' ) ) );
		}
		$state['manual_at'] = time();
		self::put( self::STATE, $state );
		self::back_with( self::pull() );
	}

	/**
	 * "Not a problem here" and "List it again".
	 */
	public static function handle_hide(): void {
		self::guard();
		check_admin_referer( self::HIDE_ACTION );
		$id   = isset( $_POST['item'] ) ? sanitize_text_field( wp_unslash( $_POST['item'] ) ) : '';
		$cve  = isset( $_POST['cve'] ) ? sanitize_text_field( wp_unslash( $_POST['cve'] ) ) : '';
		$hide = ! empty( $_POST['hide'] );
		if ( ! self::hide( $id, $cve, $hide ) ) {
			self::back( array( 'error' => __( 'That flaw is no longer listed.', 'baltoro-secure-my-site' ) ) );
		}
		/* translators: %s: CVE number. */
		self::back( array( 'success' => sprintf( $hide ? __( '%s is hidden. You can list it again at the bottom of this page.', 'baltoro-secure-my-site' ) : __( '%s is listed again.', 'baltoro-secure-my-site' ), $cve ) ) );
	}

	/**
	 * Go back to the page with the result of a download.
	 *
	 * @param string $code Result code.
	 */
	private static function back_with( string $code ): void {
		self::back( array( 'ok' === $code ? 'success' : 'error' => self::describe( $code ) ) );
	}

	/**
	 * Go back to the page with a message.
	 *
	 * @param array<string,string> $message Type to text.
	 */
	private static function back( array $message ): void {
		Page::flash( $message );
		wp_safe_redirect( Page::url( Page::VULNS ) );
		exit;
	}

	/**
	 * Save how a download went: a fixed code, never anything the server sent.
	 *
	 * @param string $code Result code.
	 */
	private static function record( string $code ): string {
		$state          = self::state();
		$state['error'] = 'ok' === $code ? '' : $code;
		$state['fails'] = 'ok' === $code ? 0 : (int) ( $state['fails'] ?? 0 ) + 1;
		self::put( self::STATE, $state );
		return $code;
	}

	/**
	 * A sentence for a result code.
	 *
	 * @param string $code Code.
	 */
	public static function describe( string $code ): string {
		$text = array(
			'ok'            => __( 'Your plugins and themes were compared with the latest list.', 'baltoro-secure-my-site' ),
			'not_connected' => __( 'Connect your site first. The list is only sent to connected sites.', 'baltoro-secure-my-site' ),
			'wait'          => __( 'The list was checked less than a minute ago. Try again shortly.', 'baltoro-secure-my-site' ),
			'fetch_failed'  => __( 'This site could not reach rules.baltorotech.com. It will try again tomorrow.', 'baltoro-secure-my-site' ),
			'http_status'   => __( 'The server did not send the list. This site will ask again tomorrow.', 'baltoro-secure-my-site' ),
			'bad_signature' => __( 'The list was not signed by BaltoroTech, so it was ignored.', 'baltoro-secure-my-site' ),
			'unknown_key'   => __( 'The list was signed with a key this version does not know. Update this plugin.', 'baltoro-secure-my-site' ),
			'revoked_key'   => __( 'The list was signed with a retired key, so it was ignored.', 'baltoro-secure-my-site' ),
			'rollback'      => __( 'The list was older than the one this site has, so it was ignored.', 'baltoro-secure-my-site' ),
			'expired'       => __( 'The list was out of date, so it was ignored.', 'baltoro-secure-my-site' ),
			'from_future'   => __( 'The list was dated in the future. Check the server clock.', 'baltoro-secure-my-site' ),
			'no_zlib'       => __( 'This server\'s PHP can\'t unpack the list. Ask your host to turn on the zlib extension.', 'baltoro-secure-my-site' ),
		);
		return $text[ $code ] ?? __( 'The list could not be read, so it was ignored.', 'baltoro-secure-my-site' );
	}

	/**
	 * Forget what installed() found. Used in tests.
	 */
	public static function flush(): void {
		self::$installed = null;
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
