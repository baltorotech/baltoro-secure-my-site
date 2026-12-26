<?php
/**
 * One-step setup for web hosts.
 *
 * @package SWPH
 */

namespace SWPH\Host;

use SWPH\Admin\Dashboard;
use SWPH\Connect\Account;
use SWPH\Connect\Connect;
use SWPH\ConfigWriter;
use SWPH\Firewall\Extended;
use SWPH\Firewall\Firewall;
use SWPH\Firewall\SelfCheck;
use SWPH\Hardening\Htaccess;
use SWPH\Plugin;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Sets up a site the way a web host would for a customer who hasn't opened the
 * plugin yet. Reached only from WP-CLI (see Command).
 *
 * - Only a site nobody has set up is touched. One with changed settings, or
 *   with another security plugin, is left as it is.
 * - The site is loaded before and after, as a visitor. If it got worse,
 *   everything is put back.
 * - Nothing that could lock the owner out is turned on. Two-factor login is
 *   offered but not made compulsory unless the host asks for it, because a
 *   site that can't send email would leave its owner without a code.
 * - Nothing about the site is sent to anyone. Connect and approvals need the
 *   site owner, so they stay off.
 * - What was changed is remembered, so undo() can put back exactly that. Once
 *   the owner uses the plugin themselves, undo() does nothing: they may rely
 *   on what is on.
 */
final class Setup {

	/**
	 * Option with what the setup changed. Not autoloaded.
	 * Keys: at, before, after, set (whether every setting was saved), rules
	 * (.htaccess rules added), waiting.
	 */
	const OPTION = 'swph_host_setup';

	/**
	 * Settings the profile turns on.
	 */
	const PROFILE = array(
		'xmlrpc_mode'         => 'limited',
		'hide_rest_users'     => true,
		'block_author_scans'  => true,
		'disable_pingbacks'   => true,
		'disable_file_editor' => true,
		'header_nosniff'      => true,
		'header_referrer'     => true,
		'header_powered_by'   => true,
		'header_frames'       => true,
		'malware_schedule'    => 'weekly',
	);

	/**
	 * Folders of other plugins that do the same job. Two firewalls on one site
	 * is the owner's choice to make, not the host's.
	 */
	const OTHERS = array(
		'all-in-one-wp-security-and-firewall',
		'better-wp-security',
		'bulletproof-security',
		'defender-security',
		'ithemes-security-pro',
		'malcare-security',
		'ninjafirewall',
		'patchstack',
		'security-ninja',
		'sucuri-scanner',
		'wordfence',
		'wp-cerber',
		'wp-defender',
		'wp-simple-firewall',
	);

	/**
	 * Seconds to wait for each page.
	 */
	const TIMEOUT = 10;

	/**
	 * Set the site up, or finish a setup that had to wait.
	 *
	 * @param array{server?:string,require_2fa?:bool,dry_run?:bool} $args server is apache, litespeed, none or auto.
	 * @return array<string,mixed> status (done, waiting, already, skipped, undone, failed or planned), reason, applied and waiting.
	 */
	public static function run( array $args = array() ): array {
		$dry    = ! empty( $args['dry_run'] );
		$record = self::record();
		$first  = array() === $record;
		$why    = self::refuse();
		if ( '' !== $why ) {
			return self::result( 'skipped', $why );
		}
		if ( ! $first && array() === $record['waiting'] ) {
			return self::result( 'already' );
		}
		// Every run, not just the first: the owner may have started since.
		if ( '' !== self::in_use( $record ) ) {
			return self::result( 'skipped', $first ? 'in_use' : 'owner_uses_it' );
		}

		$before = self::probe();
		if ( $before['home'] >= 500 || $before['login'] >= 500 ) {
			return self::result( 'failed', 'site_not_working' );
		}
		$server  = self::server( (string) ( $args['server'] ?? 'auto' ), $before['server'] );
		$profile = self::PROFILE;
		if ( empty( $args['require_2fa'] ) ) {
			$profile['twofa_roles'] = array();
		}
		if ( $dry ) {
			return self::result( 'planned', '', $first ? array_merge( array_keys( $profile ), array( 'firewall' ), '' === $server ? array() : array( 'files' ) ) : $record['waiting'] );
		}

		if ( $first ) {
			$known  = array_intersect_key( $profile, Settings::defaults() );
			$record = array(
				'at'      => time(),
				'before'  => array_intersect_key( Settings::all(), $known ),
				'after'   => $known,
				'set'     => false,
				'rules'   => array(),
				'waiting' => array( 'firewall', 'files' ),
			);
			// Stored first, so a run that is cut off can still be undone.
			self::save( $record );
		}
		$applied = array();
		if ( empty( $record['set'] ) ) {
			// The first run, or the one after a run that was cut off here.
			foreach ( $record['after'] as $key => $value ) {
				Settings::set( (string) $key, $value );
				$applied[] = (string) $key;
			}
			$record['set'] = true;
			self::save( $record );
		}
		$reach = $before['home'] > 0;
		if ( 'none' === ( $args['server'] ?? 'auto' ) ) {
			// The host says nothing reads .htaccess here, so there is nothing to wait for.
			$record['waiting'] = array_values( array_diff( $record['waiting'], array( 'files' ) ) );
		}
		foreach ( $record['waiting'] as $part ) {
			if ( 'firewall' === $part ? self::firewall( $record ) : self::files( $record, $server, $reach ) ) {
				$record['waiting'] = array_values( array_diff( $record['waiting'], array( $part ) ) );
				$applied[]         = $part;
			}
		}
		self::save( $record );

		$after = self::probe();
		if ( self::worse( $before, $after ) ) {
			// One slow answer on a busy server is no reason to undo.
			$after = self::probe();
		}
		if ( self::worse( $before, $after ) ) {
			$undo = self::put_back( $record );
			return self::result( 'undone' === $undo['status'] ? 'undone' : 'failed', 'site_got_worse' );
		}
		return self::result( array() === $record['waiting'] ? 'done' : 'waiting', '', $applied, $record['waiting'] );
	}

	/**
	 * Put back what run() changed, unless the owner has started using the plugin.
	 *
	 * @return array<string,mixed> status (undone, skipped or failed) and reason.
	 */
	public static function undo(): array {
		$record = self::record();
		if ( array() === $record ) {
			return self::result( 'skipped', '' === self::in_use() ? 'not_set_up' : 'owner_uses_it' );
		}
		if ( '' !== self::in_use( $record ) ) {
			return self::result( 'skipped', 'owner_uses_it' );
		}
		return self::put_back( $record );
	}

	/**
	 * Put back everything in the record.
	 *
	 * @param array<string,mixed> $record Record.
	 * @return array<string,mixed>
	 */
	private static function put_back( array $record ): array {
		if ( array() !== $record['rules'] ) {
			$done = Htaccess::apply( array_diff( Htaccess::active(), $record['rules'] ) );
			if ( true !== $done ) {
				return self::result( 'failed', is_wp_error( $done ) ? (string) $done->get_error_code() : 'files' );
			}
		}
		foreach ( $record['after'] as $key => $value ) {
			if ( Settings::get( (string) $key ) === $value && array_key_exists( $key, $record['before'] ) ) {
				Settings::set( (string) $key, $record['before'][ $key ] );
			}
		}
		delete_option( self::OPTION );
		return self::result( 'undone' );
	}

	/**
	 * Whether the host set this site up, and what still waits.
	 *
	 * @return array<string,mixed>
	 */
	public static function status(): array {
		$record = self::record();
		if ( array() === $record ) {
			return self::result( 'not_set_up' );
		}
		return self::result( array() === $record['waiting'] ? 'done' : 'waiting', '', array(), $record['waiting'] );
	}

	/**
	 * Why this site can't be set up from here, or ''.
	 */
	private static function refuse(): string {
		if ( is_multisite() ) {
			return 'multisite';
		}
		if ( Plugin::in_recovery_mode() ) {
			return 'recovery_mode';
		}
		return self::other() ? 'other_security_plugin' : '';
	}

	/**
	 * Whether another security plugin is active.
	 */
	private static function other(): bool {
		foreach ( (array) get_option( 'active_plugins', array() ) as $file ) {
			if ( in_array( strtok( (string) $file, '/' ), self::OTHERS, true ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the owner has set this plugin up: '' or why we think so.
	 *
	 * @param array<string,mixed> $record What run() changed, which is not the owner's doing. Empty before the first run.
	 */
	private static function in_use( array $record = array() ): string {
		if ( get_option( Dashboard::SETUP_DONE ) || array() !== Connect::asked() || Account::is_connected() ) {
			return 'in_use';
		}
		if ( Extended::enabled() || ( class_exists( 'SWPH_Gate_Enforcer', false ) && \SWPH_Gate_Enforcer::armed() ) || self::two_factor_used() ) {
			return 'in_use';
		}
		if ( array() !== array_diff( Htaccess::active(), $record['rules'] ?? array() ) ) {
			return 'in_use';
		}
		// On, or watching after a failed check, is how a new install looks.
		// Anything else is someone's choice.
		if ( 'on' !== Firewall::mode() && ! ( 'log' === Firewall::mode() && SelfCheck::stepped_back() ) ) {
			return 'in_use';
		}
		$defaults = Settings::defaults();
		foreach ( Settings::all() as $key => $value ) {
			// A run that was cut off leaves some settings as they were before.
			$ours = array( $defaults[ $key ] ?? null );
			foreach ( array( 'before', 'after' ) as $when ) {
				if ( array_key_exists( $key, $record[ $when ] ?? array() ) ) {
					$ours[] = $record[ $when ][ $key ];
				}
			}
			if ( 'firewall_mode' !== $key && ( ! array_key_exists( $key, $defaults ) || ! in_array( $value, $ours, true ) ) ) {
				return 'in_use';
			}
		}
		return '';
	}

	/**
	 * Whether anyone has set up two-factor login here.
	 */
	private static function two_factor_used(): bool {
		foreach ( array( 'swph_2fa_totp', 'swph_2fa_email_on' ) as $key ) {
			$found = get_users(
				array(
					'meta_key'     => $key, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- One WP-CLI run per site.
					'meta_compare' => 'EXISTS',
					'number'       => 1,
					'fields'       => 'ID',
				)
			);
			if ( array() !== $found ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Turn blocking on if the site's own pages get through.
	 *
	 * @param array<string,mixed> $record Record. Gets the old mode if this turned blocking on.
	 * @return bool Whether it blocks now.
	 */
	private static function firewall( array &$record ): bool {
		$mode = Firewall::mode();
		if ( ! SelfCheck::turn_on() || ! Firewall::active() ) {
			return false;
		}
		if ( 'on' !== $mode ) {
			$record['before']['firewall_mode'] = $mode;
			$record['after']['firewall_mode']  = 'on';
		}
		return true;
	}

	/**
	 * Add the .htaccess rules.
	 *
	 * @param array<string,mixed> $record Record, whose rules are filled in.
	 * @param string              $server apache, litespeed or ''.
	 * @param bool                $reach  Whether the site can load its own pages, so a bad rule would show.
	 */
	private static function files( array &$record, string $server, bool $reach ): bool {
		if ( '' === $server || ! $reach ) {
			return false;
		}
		ConfigWriter::use_server( $server );
		if ( ! Htaccess::available() ) {
			return false;
		}
		// Rules a run that was cut off here had already added are ours too.
		$had  = array_diff( Htaccess::active(), $record['rules'] );
		$want = array_keys( Htaccess::labels() );
		// Stored first, so a run that is cut off here can still be undone.
		$record['rules'] = array_values( array_diff( $want, $had ) );
		self::save( $record );
		$done            = Htaccess::apply( array_unique( array_merge( $had, $want ) ) );
		$record['rules'] = array_values( array_diff( Htaccess::active(), $had ) );
		self::save( $record );
		return true === $done;
	}

	/**
	 * Which server reads .htaccess here: what the host said, or what the site answered with.
	 *
	 * @param string $asked  apache, litespeed, none or auto.
	 * @param string $header The Server header of the home page.
	 * @return string apache, litespeed or '' for none or unknown.
	 */
	public static function server( string $asked, string $header ): string {
		if ( in_array( $asked, array( 'apache', 'litespeed' ), true ) ) {
			return $asked;
		}
		if ( 'auto' !== $asked ) {
			return '';
		}
		if ( false !== stripos( $header, 'litespeed' ) ) {
			return 'litespeed';
		}
		return false !== stripos( $header, 'apache' ) ? 'apache' : '';
	}

	/**
	 * Load the home page and the login page as a visitor.
	 *
	 * @return array{home:int,login:int,server:string} HTTP codes, 0 if there was no answer.
	 */
	private static function probe(): array {
		$out = array( 'server' => '' );
		foreach ( array(
			'home'  => home_url( '/' ),
			'login' => wp_login_url(),
		) as $name => $url ) {
			$response     = wp_remote_get(
				add_query_arg( 'swph_hc', wp_generate_password( 12, false ), $url ),
				array(
					'timeout'     => self::TIMEOUT,
					'redirection' => 3,
					'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- Core filter.
					'headers'     => array( 'Cache-Control' => 'no-cache' ),
				)
			);
			$out[ $name ] = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
			if ( 'home' === $name && ! is_wp_error( $response ) ) {
				$server        = wp_remote_retrieve_header( $response, 'server' );
				$out['server'] = is_string( $server ) ? $server : '';
			}
		}
		return $out;
	}

	/**
	 * Whether a page that worked before doesn't now.
	 *
	 * @param array<string,mixed> $before First probe.
	 * @param array<string,mixed> $after  Second probe.
	 */
	public static function worse( array $before, array $after ): bool {
		foreach ( array( 'home', 'login' ) as $page ) {
			$worked = $before[ $page ] > 0 && $before[ $page ] < 400;
			$works  = $after[ $page ] > 0 && $after[ $page ] < 400;
			if ( $worked && ! $works ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * What the setup changed, or an empty array.
	 *
	 * @return array<string,mixed>
	 */
	private static function record(): array {
		$record = get_option( self::OPTION, array() );
		if ( ! is_array( $record ) || array() === $record ) {
			return array();
		}
		foreach ( array( 'before', 'after', 'rules', 'waiting' ) as $key ) {
			$record[ $key ] = isset( $record[ $key ] ) && is_array( $record[ $key ] ) ? $record[ $key ] : array();
		}
		return $record;
	}

	/**
	 * Store the record.
	 *
	 * @param array<string,mixed> $record Record.
	 */
	private static function save( array $record ): void {
		update_option( self::OPTION, $record, false );
	}

	/**
	 * Build a result.
	 *
	 * @param string   $status  Status.
	 * @param string   $reason  Reason code.
	 * @param string[] $applied Parts turned on.
	 * @param string[] $waiting Parts that could not be turned on yet.
	 * @return array<string,mixed>
	 */
	private static function result( string $status, string $reason = '', array $applied = array(), array $waiting = array() ): array {
		return array(
			'status'  => $status,
			'reason'  => $reason,
			'applied' => array_values( $applied ),
			'waiting' => array_values( $waiting ),
		);
	}
}
