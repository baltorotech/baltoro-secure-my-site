<?php
/**
 * Baltoro Security > Activity log: browse, filter and export the log.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Module;
use SWPH\Log\Events;
use SWPH\Log\Recorder;
use SWPH\Log\Store;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The activity log page and its CSV export.
 *
 * On a network-activated install the page sits in Network Admin and shows
 * every site. When the plugin is activated per site, each site's admins see only
 * their own site's events.
 */
final class ActivityPage implements Module {

	/**
	 * Menu slug.
	 */
	const SLUG = Page::ACTIVITY;

	/**
	 * The admin-post action for the CSV export.
	 */
	const EXPORT = 'swph_log_export';

	/**
	 * Rows per page.
	 */
	const PER_PAGE = 50;

	/**
	 * Rows read per database query while exporting.
	 */
	const EXPORT_CHUNK = 1000;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( $this, 'menu' ), 13 );
		add_action( 'admin_post_' . self::EXPORT, array( $this, 'export' ) );
	}

	/**
	 * Add the submenu, after Vulnerabilities.
	 */
	public function menu(): void {
		add_submenu_page(
			Page::SLUG,
			__( 'Activity log', 'baltoro-secure-my-site' ),
			__( 'Activity log', 'baltoro-secure-my-site' ),
			Page::capability(),
			self::SLUG,
			array( $this, 'render' ),
			5
		);
	}

	/**
	 * Filters from the request, cleaned. Per-site installs are always limited
	 * to the current site.
	 *
	 * @param array<string,mixed> $source $_GET or $_POST.
	 * @return array<string,mixed>
	 */
	public static function filters( array $source ): array {
		$text = static function ( string $key ) use ( $source ): string {
			return isset( $source[ $key ] ) && is_scalar( $source[ $key ] ) ? sanitize_text_field( wp_unslash( (string) $source[ $key ] ) ) : '';
		};
		$date = static function ( string $value ): string {
			return 1 === preg_match( '/^\d{4}-\d{2}-\d{2}$/', $value ) ? $value : '';
		};

		$group    = sanitize_key( $text( 'group' ) );
		$severity = sanitize_key( $text( 'severity' ) );
		$filters  = array(
			'group'    => array_key_exists( $group, Events::groups() ) ? $group : '',
			'severity' => in_array( $severity, Store::SEVERITIES, true ) ? $severity : '',
			'user'     => substr( $text( 'user' ), 0, 60 ),
			'from'     => $date( $text( 'from' ) ),
			'to'       => $date( $text( 'to' ) ),
			'site'     => 0,
		);
		if ( is_multisite() && ! Settings::is_network() ) {
			$filters['site'] = get_current_blog_id();
		} elseif ( is_multisite() ) {
			$filters['site'] = absint( $text( 'site' ) );
		}
		return $filters;
	}

	/**
	 * Render the page.
	 */
	public function render(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only filters.
		$filters = self::filters( $_GET );
		$paged   = isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1;
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$total = Store::count( $filters );
		$pages = max( 1, (int) ceil( $total / self::PER_PAGE ) );
		$paged = min( $paged, $pages );
		$rows  = Store::query( $filters, self::PER_PAGE, ( $paged - 1 ) * self::PER_PAGE );
		$all   = is_multisite() && Settings::is_network();

		echo '<div class="wrap swph" data-testid="swph-activity">';
		echo '<h1>' . esc_html__( 'Activity log', 'baltoro-secure-my-site' ) . '</h1>';
		echo '<p class="swph-lede">' . esc_html(
			sprintf(
				/* translators: %d: number of days kept. */
				__( 'Logins, accounts and roles, application passwords, plugins, themes and edited files, settings, malware scans, exports, and changes to posts, media, comments, menus and widgets. Events are kept for %d days, then removed.', 'baltoro-secure-my-site' ),
				Store::retention_days()
			)
		) . '</p>';

		$shortens = Store::shortens_at();
		if ( $shortens > 0 ) {
			printf(
				'<div class="notice notice-warning inline" data-testid="swph-activity-shortens"><p>%s</p></div>',
				esc_html(
					sprintf(
						/* translators: 1: date, 2: number of days. */
						__( 'Pro is no longer keeping a longer history here. From %1$s, events older than %2$d days are removed. Export the log below if you want to keep them.', 'baltoro-secure-my-site' ),
						wp_date( get_option( 'date_format' ), $shortens ),
						Store::RETENTION_DAYS
					)
				)
			);
		}

		$this->render_filters( $filters, $all );

		printf(
			'<p class="swph-activity__count" data-testid="swph-activity-count" data-count="%1$d">%2$s</p>',
			(int) $total,
			esc_html( sprintf( /* translators: %s: number of events. */ _n( '%s event', '%s events', $total, 'baltoro-secure-my-site' ), number_format_i18n( $total ) ) )
		);

		echo '<table class="widefat striped" data-testid="swph-activity-table"><thead><tr>';
		$heads = array(
			__( 'Time', 'baltoro-secure-my-site' ),
			__( 'Event', 'baltoro-secure-my-site' ),
			__( 'Severity', 'baltoro-secure-my-site' ),
			__( 'User', 'baltoro-secure-my-site' ),
			__( 'IP address', 'baltoro-secure-my-site' ),
			__( 'Details', 'baltoro-secure-my-site' ),
		);
		if ( $all ) {
			$heads[] = __( 'Site', 'baltoro-secure-my-site' );
		}
		foreach ( $heads as $head ) {
			echo '<th scope="col">' . esc_html( $head ) . '</th>';
		}
		echo '</tr></thead><tbody>';

		if ( ! $rows ) {
			printf(
				'<tr><td colspan="%1$d" data-testid="swph-activity-empty">%2$s</td></tr>',
				count( $heads ),
				esc_html__( 'No events match these filters yet.', 'baltoro-secure-my-site' )
			);
		}
		$pills  = array(
			'info'     => 'pass',
			'warning'  => 'warn',
			'critical' => 'fail',
		);
		$labels = Events::severities();
		foreach ( $rows as $row ) {
			$time     = strtotime( (string) $row['created_at'] . ' UTC' );
			$severity = (string) $row['severity'];
			printf( '<tr data-testid="swph-activity-row" data-event="%s">', esc_attr( (string) $row['event'] ) );
			printf(
				'<td><time datetime="%1$s" title="%2$s">%3$s</time></td>',
				esc_attr( gmdate( 'c', (int) $time ) ),
				esc_attr( (string) $row['created_at'] . ' UTC' ),
				esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $time ) )
			);
			echo '<td>' . esc_html( Events::label( (string) $row['event'] ) ) . '</td>';
			printf(
				'<td><span class="swph-pill swph-pill--%1$s">%2$s</span></td>',
				esc_attr( $pills[ $severity ] ?? 'pass' ),
				esc_html( $labels[ $severity ] ?? $severity )
			);
			echo '<td>' . esc_html( '' !== (string) $row['user_login'] ? (string) $row['user_login'] : '—' ) . '</td>';
			echo '' !== (string) $row['ip'] ? '<td><code>' . esc_html( (string) $row['ip'] ) . '</code></td>' : '<td>—</td>';
			echo '<td>' . esc_html( Events::detail( $row ) ) . '</td>';
			if ( $all ) {
				echo '<td>' . esc_html( (string) (int) $row['site_id'] ) . '</td>';
			}
			echo '</tr>';
		}
		echo '</tbody></table>';

		if ( $pages > 1 ) {
			$links = paginate_links(
				array(
					'base'      => add_query_arg( 'paged', '%#%' ),
					'format'    => '',
					'current'   => $paged,
					'total'     => $pages,
					'prev_text' => __( '&laquo; Newer', 'baltoro-secure-my-site' ),
					'next_text' => __( 'Older &raquo;', 'baltoro-secure-my-site' ),
				)
			);
			echo '<div class="tablenav bottom"><div class="tablenav-pages" data-testid="swph-activity-pages">' . wp_kses_post( (string) $links ) . '</div></div>';
		}

		$this->render_export( $filters );
		echo '</div>';
	}

	/**
	 * The filter form.
	 *
	 * @param array<string,mixed> $filters Current filters.
	 * @param bool                $all     Whether all sites are shown.
	 */
	private function render_filters( array $filters, bool $all ): void {
		echo '<form method="get" class="swph-activity__filters" data-testid="swph-activity-filters" style="display:flex;flex-wrap:wrap;gap:8px 12px;align-items:flex-end;margin:16px 0;">';
		echo '<input type="hidden" name="page" value="' . esc_attr( self::SLUG ) . '">';

		echo '<p style="margin:0"><label for="swph-group">' . esc_html__( 'Type', 'baltoro-secure-my-site' ) . '</label><br><select id="swph-group" name="group">';
		echo '<option value="">' . esc_html__( 'All events', 'baltoro-secure-my-site' ) . '</option>';
		foreach ( Events::groups() as $code => $label ) {
			printf( '<option value="%1$s"%2$s>%3$s</option>', esc_attr( $code ), selected( $filters['group'], $code, false ), esc_html( $label ) );
		}
		echo '</select></p>';

		echo '<p style="margin:0"><label for="swph-severity">' . esc_html__( 'Severity', 'baltoro-secure-my-site' ) . '</label><br><select id="swph-severity" name="severity">';
		echo '<option value="">' . esc_html__( 'Any', 'baltoro-secure-my-site' ) . '</option>';
		foreach ( Events::severities() as $code => $label ) {
			printf( '<option value="%1$s"%2$s>%3$s</option>', esc_attr( $code ), selected( $filters['severity'], $code, false ), esc_html( $label ) );
		}
		echo '</select></p>';

		printf(
			'<p style="margin:0"><label for="swph-user">%1$s</label><br><input type="search" id="swph-user" name="user" value="%2$s" maxlength="60"></p>',
			esc_html__( 'User', 'baltoro-secure-my-site' ),
			esc_attr( (string) $filters['user'] )
		);
		printf(
			'<p style="margin:0"><label for="swph-from">%1$s</label><br><input type="date" id="swph-from" name="from" value="%2$s"></p>',
			esc_html__( 'From', 'baltoro-secure-my-site' ),
			esc_attr( (string) $filters['from'] )
		);
		printf(
			'<p style="margin:0"><label for="swph-to">%1$s</label><br><input type="date" id="swph-to" name="to" value="%2$s"></p>',
			esc_html__( 'To', 'baltoro-secure-my-site' ),
			esc_attr( (string) $filters['to'] )
		);
		if ( $all ) {
			printf(
				'<p style="margin:0"><label for="swph-site">%1$s</label><br><input type="number" id="swph-site" name="site" min="0" value="%2$s" class="small-text"></p>',
				esc_html__( 'Site ID', 'baltoro-secure-my-site' ),
				esc_attr( $filters['site'] ? (string) $filters['site'] : '' )
			);
		}
		echo '<p style="margin:0"><button type="submit" class="button" data-testid="swph-activity-filter">' . esc_html__( 'Filter', 'baltoro-secure-my-site' ) . '</button> ';
		echo '<a class="button-link" href="' . esc_url( Page::url( self::SLUG ) ) . '">' . esc_html__( 'Clear', 'baltoro-secure-my-site' ) . '</a></p>';
		echo '</form>';
	}

	/**
	 * The export form. Sends the same filters.
	 *
	 * @param array<string,mixed> $filters Current filters.
	 */
	private function render_export( array $filters ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin-top:16px">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::EXPORT ) . '">';
		wp_nonce_field( self::EXPORT );
		foreach ( array( 'group', 'severity', 'user', 'from', 'to', 'site' ) as $key ) {
			if ( ! empty( $filters[ $key ] ) ) {
				printf( '<input type="hidden" name="%1$s" value="%2$s">', esc_attr( $key ), esc_attr( (string) $filters[ $key ] ) );
			}
		}
		echo '<button type="submit" class="button" data-testid="swph-activity-export">' . esc_html__( 'Export as CSV', 'baltoro-secure-my-site' ) . '</button>';
		echo ' <span class="description">' . esc_html__( 'Exports every event that matches the filters above.', 'baltoro-secure-my-site' ) . '</span>';
		echo '</form>';
	}

	/**
	 * Stream the CSV.
	 */
	public function export(): void {
		Page::guard();
		check_admin_referer( self::EXPORT );
		$filters = self::filters( $_POST );
		// Before the download starts, so a copy taken by an intruder shows up.
		Recorder::record( 'log.exported', 'warning' );

		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="activity-log-' . gmdate( 'Y-m-d' ) . '.csv"' );
		header( 'X-Content-Type-Options: nosniff' );

		$out = fopen( 'php://output', 'w' );
		if ( false === $out ) {
			exit;
		}
		fputcsv( $out, array( 'time_utc', 'event', 'description', 'severity', 'user_id', 'user', 'ip', 'object_type', 'object_id', 'details', 'site_id' ), ',', '"', '' );
		if ( function_exists( 'set_time_limit' ) ) {
			set_time_limit( 300 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Large exports.
		}
		// Page by id, not OFFSET, so rows written during the export don't repeat.
		do {
			$rows = Store::query( $filters, self::EXPORT_CHUNK, 0 );
			foreach ( $rows as $row ) {
				// No escape character: plain RFC 4180 quoting, and no PHP 8.4 deprecation.
				fputcsv( $out, array_map( array( __CLASS__, 'csv_cell' ), self::csv_row( $row ) ), ',', '"', '' );
			}
			$more = count( $rows ) === self::EXPORT_CHUNK;
			if ( $more ) {
				$filters['before_id'] = (int) end( $rows )['id'];
			}
		} while ( $more );
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- php://output stream.
		exit;
	}

	/**
	 * One row's CSV fields.
	 *
	 * @param array<string,mixed> $row Stored row.
	 * @return array<int,string>
	 */
	public static function csv_row( array $row ): array {
		return array(
			(string) $row['created_at'],
			(string) $row['event'],
			Events::label( (string) $row['event'] ),
			(string) $row['severity'],
			(string) $row['user_id'],
			(string) $row['user_login'],
			(string) $row['ip'],
			(string) $row['object_type'],
			(string) $row['object_id'],
			Events::detail( $row ),
			(string) $row['site_id'],
		);
	}

	/**
	 * Stop a spreadsheet from running a cell as a formula. Names typed at the
	 * login form are the attacker's, so anything whose first non-space
	 * character is = + - @ or a tab or line break gets a leading quote.
	 *
	 * @param string $value Cell.
	 */
	public static function csv_cell( string $value ): string {
		$start = ltrim( $value, ' ' );
		if ( '' !== $start && false !== strpos( "=+-@\t\r\n", $start[0] ) ) {
			return "'" . $value;
		}
		return $value;
	}
}
