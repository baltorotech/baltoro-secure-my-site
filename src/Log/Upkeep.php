<?php
/**
 * Activity log upkeep: old events, privacy tools and Pro 1.0.
 *
 * @package SWPH
 */

namespace SWPH\Log;

use SWPH\Module;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Deletes old events every day and answers WordPress's personal data export
 * and erasure tools. Also keeps the log when Pro 1.0 is deleted, because that
 * version's clean-up would drop it.
 */
final class Upkeep implements Module {

	/**
	 * Daily clean-up hook.
	 */
	const CRON = 'swph_log_prune';

	/**
	 * Site transient that stops the shared table being pruned more than once
	 * a day when several sites run the job.
	 */
	const LOCK = 'swph_log_pruned';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		Store::note_history();
		add_action( 'pre_uninstall_plugin', array( __CLASS__, 'before_uninstall' ) );
		add_action( 'deleted_plugin', array( __CLASS__, 'after_delete' ), 1 );
		add_action( 'admin_init', array( __CLASS__, 'privacy_text' ) );
		add_action( self::CRON, array( __CLASS__, 'prune' ) );
		add_filter( 'wp_privacy_personal_data_exporters', array( $this, 'exporters' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( $this, 'erasers' ) );
		if ( ! wp_next_scheduled( self::CRON ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON );
		}
	}

	/**
	 * A plugin is about to run its uninstall code.
	 *
	 * @param string $plugin Plugin file.
	 */
	public static function before_uninstall( $plugin ): void {
		// Not when this plugin was just deleted in the same request: then the log goes too.
		if ( LegacyPro::is_file( (string) $plugin ) && is_file( SWPH_FILE ) ) {
			add_filter( 'query', array( Store::class, 'refuse_drop' ), PHP_INT_MAX );
		}
	}

	/**
	 * A plugin's files are gone, its uninstall code before them.
	 *
	 * @param string $plugin Plugin file.
	 */
	public static function after_delete( $plugin ): void {
		if ( LegacyPro::is_file( (string) $plugin ) ) {
			remove_filter( 'query', array( Store::class, 'refuse_drop' ), PHP_INT_MAX );
		}
	}

	/**
	 * Suggest a paragraph for the site's privacy policy.
	 */
	public static function privacy_text(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		wp_add_privacy_policy_content(
			'Baltoro Secure My Site',
			'<p>' . esc_html(
				sprintf(
					/* translators: %d: number of days. */
					__( 'To keep this site secure, we record logins, failed logins and changes to accounts, application passwords, plugins, themes, files, settings and content. Each record holds the time, the user name and the IP address, and for content the title of the post or the name of the file. Records stay on this site and are deleted after %d days.', 'baltoro-secure-my-site' ),
					Store::retention_days()
				)
			) . '</p>'
		);
	}

	/**
	 * Remove old events, once a day across the network.
	 */
	public static function prune(): void {
		if ( get_site_transient( self::LOCK ) ) {
			return;
		}
		set_site_transient( self::LOCK, 1, 20 * HOUR_IN_SECONDS );
		Store::prune( time() );
	}

	/**
	 * Stop the daily job on this site.
	 */
	public static function unschedule(): void {
		wp_clear_scheduled_hook( self::CRON );
	}

	/**
	 * Limit privacy tools to this site when Pro is activated per site.
	 */
	private static function site(): int {
		return is_multisite() && ! Settings::is_network() ? get_current_blog_id() : 0;
	}

	/**
	 * Register the privacy exporter.
	 *
	 * @param mixed $exporters Exporters.
	 * @return array<string,mixed>
	 */
	public function exporters( $exporters ): array {
		$exporters                      = (array) $exporters;
		$exporters['swph-activity-log'] = array(
			'exporter_friendly_name' => __( 'Security activity log', 'baltoro-secure-my-site' ),
			'callback'               => array( __CLASS__, 'export_personal' ),
		);
		return $exporters;
	}

	/**
	 * Register the privacy eraser.
	 *
	 * @param mixed $erasers Erasers.
	 * @return array<string,mixed>
	 */
	public function erasers( $erasers ): array {
		$erasers                      = (array) $erasers;
		$erasers['swph-activity-log'] = array(
			'eraser_friendly_name' => __( 'Security activity log', 'baltoro-secure-my-site' ),
			'callback'             => array( __CLASS__, 'erase_personal' ),
		);
		return $erasers;
	}

	/**
	 * A person's log entries (by them or about them), for WordPress's
	 * personal data export.
	 *
	 * @param string $email Email address.
	 * @param int    $page  Page, from 1.
	 * @return array<string,mixed>
	 */
	public static function export_personal( $email, $page = 1 ): array {
		$people = self::people( (string) $email );
		if ( array() === $people ) {
			return array(
				'data' => array(),
				'done' => true,
			);
		}
		$per  = 200;
		$rows = self::rows_for( $people, $per, max( 0, ( (int) $page - 1 ) * $per ) );
		$data = array();
		$ids  = array_column( $people, 'id' );
		foreach ( $rows as $row ) {
			$entry = array(
				'group_id'    => 'swph-activity-log',
				'group_label' => __( 'Security activity log', 'baltoro-secure-my-site' ),
				'item_id'     => 'swph-event-' . $row['id'],
				'data'        => array(
					array(
						'name'  => __( 'Time (UTC)', 'baltoro-secure-my-site' ),
						'value' => $row['created_at'],
					),
					array(
						'name'  => __( 'Event', 'baltoro-secure-my-site' ),
						'value' => Events::label( (string) $row['event'] ),
					),
				),
			);
			if ( self::acted( $row, $ids ) ) {
				$entry['data'][] = array(
					'name'  => __( 'IP address', 'baltoro-secure-my-site' ),
					'value' => $row['ip'],
				);
			}
			$data[] = $entry;
		}
		return array(
			'data' => $data,
			'done' => count( $rows ) < $per,
		);
	}

	/**
	 * Whether the person did this themselves, so the address on it is theirs.
	 * A change to their account carries the address of whoever made it, and a
	 * failed login names the account someone tried.
	 *
	 * @param array<string,mixed> $row Stored row.
	 * @param int[]               $ids The person's account numbers.
	 */
	public static function acted( array $row, array $ids ): bool {
		$who = (int) ( $row['user_id'] ?? 0 );
		return $who > 0 && in_array( $who, $ids, true ) && ! in_array( $row['event'] ?? '', Events::NOT_THEIRS, true );
	}

	/**
	 * Who an email address belongs to: an account, and any since deleted.
	 *
	 * @param string $email Email address.
	 * @return array<int,array{id:int,login:string}>
	 */
	private static function people( string $email ): array {
		$people = Store::deleted_accounts( $email, self::site() );
		$user   = get_user_by( 'email', $email );
		if ( $user ) {
			$people[] = array(
				'id'    => (int) $user->ID,
				'login' => (string) $user->user_login,
			);
		}
		return $people;
	}

	/**
	 * Rows by or about a person's accounts.
	 *
	 * @param array<int,array{id:int,login:string}> $people Their accounts.
	 * @param int                                   $limit  Rows.
	 * @param int                                   $offset Skip.
	 * @return array<int,array<string,mixed>>
	 */
	private static function rows_for( array $people, int $limit, int $offset ): array {
		global $wpdb;
		$table   = Store::table();
		$site    = self::site();
		$in_site = $site > 0 ? $wpdb->prepare( ' AND site_id = %d', $site ) : '';
		$who     = array();
		foreach ( $people as $person ) {
			// A name without an account number is a failed login; with one, the
			// number decides, because a name can be used again by someone else.
			$who[] = $wpdb->prepare( "user_id = %d OR ( user_id = 0 AND user_login <> '' AND user_login = %s ) OR ( object_type = 'user' AND object_id = %s )", $person['id'], $person['login'], (string) $person['id'] ) . ' OR ' . Store::authored( $person['id'] );
		}
		$who = implode( ' OR ', $who );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table; $who and $in_site are prepared.
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, created_at, event, user_id, ip FROM {$table} WHERE ( {$who} ){$in_site} ORDER BY id LIMIT %d OFFSET %d", $limit, $offset ), ARRAY_A );
	}

	/**
	 * Remove a person's name and address from the log, for WordPress's
	 * personal data erasure. The events themselves stay.
	 *
	 * @param string $email Email address.
	 * @return array<string,mixed>
	 */
	public static function erase_personal( $email ): array {
		$changed = 0;
		foreach ( self::people( (string) $email ) as $person ) {
			$changed += Store::anonymise( $person['id'], $person['login'], self::site() );
		}
		if ( $changed > 0 ) {
			// Says who did it and how much, never whose data it was: an intruder
			// could use this tool to hide.
			Recorder::record( 'log.erased', 'critical', array( 'context' => array( 'entries' => $changed ) ) );
		}
		return array(
			'items_removed'  => $changed > 0,
			'items_retained' => false,
			'messages'       => array(),
			'done'           => true,
		);
	}
}
