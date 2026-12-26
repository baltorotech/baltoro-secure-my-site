<?php
/**
 * Security score widget on the WordPress dashboard.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Firewall\Firewall;
use SWPH\Firewall\Log;
use SWPH\Firewall\Stats;
use SWPH\Module;
use SWPH\Settings;
use SWPH\Score\Checks;
use SWPH\Score\Score;

defined( 'ABSPATH' ) || exit;

/**
 * Leads with what the firewall blocked in the last week, as a number and a
 * chart, then the kinds of attack and IPs blocked most, with the score
 * beside it. Without the firewall it shows the score and the few checks
 * that matter most. Both link on to the plugin's screens. Read-only, no outside requests, and hidden from anyone who
 * can't manage the plugin. People can hide it under Screen Options.
 */
final class Widget implements Module {

	/**
	 * Widget ID.
	 */
	const ID = 'swph_security_score';

	/**
	 * How many open checks to list.
	 */
	const LIMIT = 3;

	/**
	 * Site transient holding the last check: score, counts, top checks and time.
	 */
	const CACHE = 'swph_score_cache';

	/**
	 * How long a check stays fresh without a change.
	 */
	const TTL = 12 * HOUR_IN_SECONDS;

	/**
	 * Form action for "Recheck now".
	 */
	const RECHECK = 'swph_recheck';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( Settings::is_network() ? 'wp_network_dashboard_setup' : 'wp_dashboard_setup', array( $this, 'add' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'styles' ) );
		add_action( 'admin_post_' . self::RECHECK, array( $this, 'handle_recheck' ) );
		// Any change to our own options can change the score, so the next look rechecks.
		foreach ( array( 'added_option', 'updated_option', 'deleted_option', 'add_site_option', 'update_site_option', 'delete_site_option' ) as $hook ) {
			add_action( $hook, array( __CLASS__, 'maybe_flush' ) );
		}
	}

	/**
	 * Where the last check is kept. On multisite with the plugin activated per
	 * site, each site has its own score, and some checks are only for super
	 * admins, so they don't share a copy.
	 *
	 * @param bool $super Whether the copy is for super admins.
	 */
	private static function cache( bool $super ): string {
		return is_multisite() && ! Settings::is_network() ? self::CACHE . '_' . get_current_blog_id() . ( $super ? 's' : '' ) : self::CACHE;
	}

	/**
	 * The last check, running it again when it is missing or stale.
	 *
	 * @param bool $fresh Run the checks now whatever the cache holds.
	 * @return array{score:int,counts:array<string,int>,top:array[],time:int}
	 */
	public static function result( bool $fresh = false ): array {
		$cached = $fresh ? false : get_site_transient( self::cache( current_user_can( 'manage_network_options' ) ) );
		if ( is_array( $cached ) && isset( $cached['score'], $cached['counts'], $cached['top'], $cached['time'] ) ) {
			return $cached;
		}
		return self::store( Checks::all() );
	}

	/**
	 * Save a check result as the latest one.
	 *
	 * @param array[] $checks Checks built with Checks::make().
	 * @return array{score:int,counts:array<string,int>,top:array[],time:int}
	 */
	public static function store( array $checks ): array {
		$top = array();
		foreach ( self::top( $checks ) as $check ) {
			$top[] = array(
				'group'  => (string) $check['group'],
				'title'  => (string) $check['title'],
				'status' => (string) $check['status'],
			);
		}
		$result = array(
			'score'  => Score::of( $checks ),
			'counts' => Score::counts( $checks ),
			'top'    => $top,
			'time'   => time(),
		);
		/**
		 * Fires when the security score was worked out. Before it is saved, because
		 * saving any of our options drops the saved score.
		 *
		 * @since 1.2.1
		 *
		 * @param int $score Score out of 100.
		 */
		do_action( 'swph_score_checked', $result['score'] );
		set_site_transient( self::cache( current_user_can( 'manage_network_options' ) ), $result, self::TTL );
		return $result;
	}

	/**
	 * Drop the saved result when one of our options changes.
	 *
	 * @param string $option Option name.
	 */
	public static function maybe_flush( $option ): void {
		if ( 0 === strpos( (string) $option, 'swph_' ) ) {
			foreach ( array_unique( array( self::cache( false ), self::cache( true ) ) ) as $cache ) {
				delete_site_transient( $cache );
			}
		}
	}

	/**
	 * "Recheck now": run every check again and go back to the dashboard.
	 */
	public function handle_recheck(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'baltoro-secure-my-site' ), 403 );
		}
		check_admin_referer( self::RECHECK );
		self::result( true );
		$back = Settings::is_network() ? network_admin_url() : admin_url();
		wp_safe_redirect( $back . '#' . self::ID );
		exit;
	}

	/**
	 * Add the widget for people who manage the plugin.
	 */
	public function add(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		/**
		 * Filters whether the dashboard widget is shown.
		 *
		 * @param bool $show Whether to show it.
		 */
		if ( ! apply_filters( 'swph_dashboard_widget', true ) ) {
			return;
		}
		/**
		 * Filters a short tag shown after the widget's title, such as "Pro".
		 *
		 * @since 1.3.0
		 *
		 * @param string $tag Tag text; empty for none.
		 */
		$tag   = (string) apply_filters( 'swph_dashboard_widget_tag', '' );
		$title = Brand::NAME . ( '' === $tag ? '' : ' <span class="swph-widget__tag">' . esc_html( $tag ) . '</span>' );
		// Screen Options lists the plain name. New dashboards get the widget first.
		wp_add_dashboard_widget( self::ID, $title, array( $this, 'render' ), null, array( '__widget_basename' => Brand::NAME ), 'normal', 'high' );
	}

	/**
	 * Our styles on the dashboard.
	 *
	 * @param string $hook Admin page hook.
	 */
	public function styles( $hook ): void {
		if ( 'index.php' !== (string) $hook || ! current_user_can( Page::capability() ) ) {
			return;
		}
		wp_enqueue_style( 'swph-admin', plugins_url( 'assets/css/admin.css', SWPH_FILE ), array(), SWPH_VERSION );
	}

	/**
	 * The open checks worth showing: failures first, then suggestions, the
	 * heaviest first within each.
	 *
	 * @param array[] $checks Checks built with Checks::make().
	 * @param int     $limit  Most to return.
	 * @return array[]
	 */
	public static function top( array $checks, int $limit = self::LIMIT ): array {
		$rank = array(
			Checks::FAIL => 0,
			Checks::WARN => 1,
		);
		$open = array_values(
			array_filter(
				$checks,
				static function ( $check ) use ( $rank ) {
					return isset( $rank[ (string) ( $check['status'] ?? '' ) ] ) && (int) ( $check['weight'] ?? 0 ) > 0;
				}
			)
		);
		// Keep the catalogue order for ties (it runs from most to least important).
		// usort() is not stable before PHP 8, so the position breaks ties.
		foreach ( $open as $i => $check ) {
			$open[ $i ]['_pos'] = $i;
		}
		usort(
			$open,
			static function ( $a, $b ) use ( $rank ) {
				return array( $rank[ $a['status'] ], - (int) $a['weight'], $a['_pos'] ) <=> array( $rank[ $b['status'] ], - (int) $b['weight'], $b['_pos'] );
			}
		);
		foreach ( $open as $i => $check ) {
			unset( $open[ $i ]['_pos'] );
		}
		return array_slice( $open, 0, max( 0, $limit ) );
	}

	/**
	 * The newer version WordPress has found for this plugin, or '' when it is
	 * up to date or nobody has checked yet. Reads the update check WordPress
	 * already keeps; it never asks WordPress.org itself.
	 */
	public static function update_available(): string {
		$updates = get_site_transient( 'update_plugins' );
		$file    = plugin_basename( SWPH_FILE );
		if ( ! is_object( $updates ) || empty( $updates->response[ $file ] ) || ! is_object( $updates->response[ $file ] ) ) {
			return '';
		}
		$new = (string) ( $updates->response[ $file ]->new_version ?? '' );
		return ( '' !== $new && version_compare( $new, SWPH_VERSION, '>' ) ) ? $new : '';
	}

	/**
	 * The installed version, with a link to update when a newer one is out.
	 */
	private static function version_line(): void {
		echo '<p class="swph-widget__version" data-testid="swph-widget-version">';
		/* translators: %s: installed plugin version, such as 1.2.1. */
		echo esc_html( sprintf( __( 'Version %s', 'baltoro-secure-my-site' ), SWPH_VERSION ) );
		$new = self::update_available();
		if ( '' !== $new && current_user_can( 'update_plugins' ) ) {
			printf(
				' <a href="%1$s" data-testid="swph-widget-update">%2$s</a>',
				esc_url( Settings::is_network() ? network_admin_url( 'update-core.php' ) : admin_url( 'update-core.php' ) ),
				/* translators: %s: the newer plugin version. */
				esc_html( sprintf( __( 'Update to %s', 'baltoro-secure-my-site' ), $new ) )
			);
		}
		echo '</p>';
	}

	/**
	 * Names for the kinds of attack, as Stats::group_of() returns them.
	 *
	 * @return array<string,string>
	 */
	public static function group_labels(): array {
		return array(
			'sql'      => __( 'SQL injection', 'baltoro-secure-my-site' ),
			'xss'      => __( 'Cross-site scripting', 'baltoro-secure-my-site' ),
			'code'     => __( 'Code injection', 'baltoro-secure-my-site' ),
			'files'    => __( 'Probes for private files', 'baltoro-secure-my-site' ),
			'takeover' => __( 'Attempts to make an administrator', 'baltoro-secure-my-site' ),
			'uploads'  => __( 'Uploads of hidden code', 'baltoro-secure-my-site' ),
			'known'    => __( 'Attacks on known flaws', 'baltoro-secure-my-site' ),
			'tools'    => __( 'Attack tools and broken requests', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Whether the widget leads with the firewall's week. It does while the
	 * firewall runs, and while there is a week of work to show after it was
	 * turned off.
	 *
	 * @param array<string,mixed> $week Stats::week().
	 */
	public static function shows_proof( array $week ): bool {
		return Firewall::active() || (int) $week['total'] > 0 || (int) $week['locks'] > 0;
	}

	/**
	 * Render the widget.
	 */
	public function render(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		$result = self::result();
		$score  = (int) $result['score'];
		$counts = (array) $result['counts'];
		$todo   = (int) ( $counts[ Checks::FAIL ] ?? 0 );
		$warn   = (int) ( $counts[ Checks::WARN ] ?? 0 );
		$top    = (array) $result['top'];
		$url    = Page::url( Page::SLUG );
		$week   = Stats::week( Log::get(), time() );
		$proof  = self::shows_proof( $week );

		echo '<div class="swph swph-widget' . ( $proof ? ' swph-widget--proof' : '' ) . '" data-testid="swph-widget">';
		if ( $proof ) {
			self::proof_panel( $score, $week );
			// Only the things to do; suggestions wait behind the footer link.
			$top = array_values(
				array_filter(
					$top,
					static function ( $check ) {
						return Checks::FAIL === ( $check['status'] ?? '' );
					}
				)
			);
		} else {
			self::score_panel( $score, $todo, $warn );
		}

		/**
		 * Fires under the widget's navy panel, before its lists. Pro adds recent
		 * activity here.
		 *
		 * @since 1.3.0
		 *
		 * @param array<string,mixed> $week Stats::week(): the firewall's last 7 days.
		 */
		do_action( 'swph_dashboard_widget_sections', $week );

		if ( $proof ) {
			self::blocked_lists( $week );
		}
		self::checks_list( $top, $url, $proof );
		self::footer( $todo, $warn, $url, $proof, (int) $result['time'] );

		/**
		 * Fires at the end of the dashboard widget. The Pro add-on uses it for a
		 * small, dismissible note. Keep anything printed here short.
		 *
		 * @param int               $score  Score out of 100.
		 * @param array<string,int> $counts Checks by status.
		 */
		do_action( 'swph_dashboard_widget_footer', $score, $counts );
		echo '</div>';
	}

	/**
	 * The navy panel when the firewall has a week to show: blocks in the last 7
	 * days as a number and a chart, with the score beside it.
	 *
	 * @param int                 $score Score.
	 * @param array<string,mixed> $week  Stats::week().
	 */
	private static function proof_panel( int $score, array $week ): void {
		$total   = (int) $week['total'];
		$watched = 'log' === Firewall::mode() && Firewall::active();
		if ( $watched ) {
			$caption = 0 === $total
				? __( 'The firewall is only watching, so it blocks nothing yet.', 'baltoro-secure-my-site' )
				: __( 'The firewall is only watching now, so new attacks get through.', 'baltoro-secure-my-site' );
		} elseif ( ! Firewall::active() ) {
			$caption = __( 'The firewall is off now.', 'baltoro-secure-my-site' );
		} elseif ( 0 === $total ) {
			$caption = __( 'The firewall is on and checks every request.', 'baltoro-secure-my-site' );
		} else {
			$caption = '';
		}

		echo '<div class="swph-widget__panel swph-widget__panel--proof">';
		echo '<div class="swph-widget__proof">';
		echo '<div class="swph-widget__lead">';
		echo '<div class="swph-widget__summary">';
		printf(
			'<p class="swph-widget__count" data-testid="swph-widget-blocked" data-count="%1$d">%2$s</p>',
			(int) $total,
			esc_html( number_format_i18n( $total ) )
		);
		/* translators: Follows a number of blocked requests, such as "1,284". */
		echo '<p class="swph-widget__text">' . esc_html( _n( 'attack blocked in the last 7 days', 'attacks blocked in the last 7 days', $total, 'baltoro-secure-my-site' ) ) . '</p>';
		if ( '' !== $caption ) {
			echo '<p class="swph-widget__text swph-widget__text--note" data-testid="swph-widget-firewall-state">' . esc_html( $caption ) . '</p>';
		}

		/**
		 * Fires in the widget's navy panel, under the week's number of blocks.
		 * Pro says how many of them its own rules stopped. Print one short
		 * paragraph with the swph-widget__text class at most.
		 *
		 * @since 1.3.0
		 *
		 * @param array<string,mixed> $week Stats::week().
		 */
		do_action( 'swph_dashboard_widget_panel', $week );
		echo '</div>';
		Dashboard::badge( $score, 'swph-score--compact swph-score--mini' );
		echo '</div>';
		self::chart( (array) $week['days'] );
		self::version_line();
		echo '</div></div>';
	}

	/**
	 * Blocks per day as bars, oldest first, with today last.
	 *
	 * @param array<string,int> $days Date (UTC) => blocks.
	 */
	private static function chart( array $days ): void {
		$max    = max( 1, max( array_merge( array( 0 ), array_values( $days ) ) ) );
		$utc    = new \DateTimeZone( 'UTC' );
		$last   = (string) array_key_last( $days );
		$bars   = '';
		$labels = '';
		$spoken = array();
		foreach ( $days as $day => $count ) {
			$time     = (int) strtotime( $day . ' 12:00:00 UTC' );
			$name     = $day === $last ? __( 'Today', 'baltoro-secure-my-site' ) : (string) wp_date( 'D', $time, $utc );
			$share    = $count > 0 ? max( 6, (int) round( 100 * $count / $max ) ) : 0;
			$bars    .= sprintf( '<span class="swph-widget__bar%1$s" style="height:%2$d%%"></span>', $count > 0 ? '' : ' swph-widget__bar--none', (int) $share );
			$labels  .= '<span>' . esc_html( $name ) . '</span>';
			$spoken[] = $name . ' ' . number_format_i18n( (int) $count );
		}
		printf(
			'<div class="swph-widget__chart" role="img" aria-label="%1$s"><div class="swph-widget__bars" aria-hidden="true">%2$s</div><div class="swph-widget__days" aria-hidden="true">%3$s</div></div>',
			/* translators: %s: list of days with the number blocked on each, such as "Mon 12, Tue 40". */
			esc_attr( sprintf( __( 'Attacks blocked each day: %s', 'baltoro-secure-my-site' ), implode( ', ', $spoken ) ) ),
			$bars, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built above from integers.
			$labels // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above.
		);
	}

	/**
	 * The navy panel without the firewall: the score and what is left to do.
	 *
	 * @param int $score Score.
	 * @param int $todo  Checks to do.
	 * @param int $warn  Suggestions.
	 */
	private static function score_panel( int $score, int $todo, int $warn ): void {
		if ( $todo > 0 ) {
			/* translators: %d: number of checks to do. */
			$headline = sprintf( _n( '%d thing to do', '%d things to do', $todo, 'baltoro-secure-my-site' ), $todo );
			$text     = __( 'Start with the ones that matter most:', 'baltoro-secure-my-site' );
		} elseif ( $warn > 0 ) {
			$headline = __( 'The essentials are done', 'baltoro-secure-my-site' );
			/* translators: %d: number of suggestions. */
			$text = sprintf( _n( '%d suggestion left to raise your score:', '%d suggestions left to raise your score:', $warn, 'baltoro-secure-my-site' ), $warn );
		} else {
			$headline = __( 'Every check is done', 'baltoro-secure-my-site' );
			$text     = __( 'Nothing left to do right now.', 'baltoro-secure-my-site' );
		}
		echo '<div class="swph-widget__panel">';
		Dashboard::badge( $score, 'swph-score--compact' );
		echo '<div class="swph-widget__summary">';
		echo '<p class="swph-widget__headline">' . esc_html( $headline ) . '</p>';
		echo '<p class="swph-widget__text">' . esc_html( $text ) . '</p>';
		self::version_line();
		echo '</div></div>';
	}

	/**
	 * The kinds of attack blocked most, lockouts, and the IPs blocked most.
	 *
	 * @param array<string,mixed> $week Stats::week().
	 */
	private static function blocked_lists( array $week ): void {
		$labels = self::group_labels();
		$rows   = array();
		foreach ( array_slice( (array) $week['groups'], 0, 3, true ) as $group => $count ) {
			if ( $count > 0 && isset( $labels[ $group ] ) ) {
				$rows[] = array( $labels[ $group ], $count, '' );
			}
		}
		if ( (int) $week['locks'] > 0 ) {
			$rows[] = array( __( 'Login lockouts after wrong passwords', 'baltoro-secure-my-site' ), (int) $week['locks'], '' );
		}
		self::section( __( 'Most blocked', 'baltoro-secure-my-site' ), $rows, 'swph-widget-groups' );

		$rows = array();
		foreach ( array_slice( (array) $week['ips'], 0, 3, true ) as $ip => $count ) {
			if ( $count > 1 ) {
				$rows[] = array( (string) $ip, $count, 'ip' );
			}
		}
		self::section( __( 'IPs blocked most', 'baltoro-secure-my-site' ), $rows, 'swph-widget-ips' );
	}

	/**
	 * A small titled list of names and counts.
	 *
	 * @param string                                    $title  Heading.
	 * @param array<int,array{0:string,1:int,2:string}> $rows   Name, count, "ip" for an address.
	 * @param string                                    $testid Test id.
	 */
	public static function section( string $title, array $rows, string $testid ): void {
		if ( array() === $rows ) {
			return;
		}
		echo '<div class="swph-widget__section" data-testid="' . esc_attr( $testid ) . '">';
		echo '<h3 class="swph-widget__label">' . esc_html( $title ) . '</h3><ul class="swph-widget__rows">';
		foreach ( $rows as $row ) {
			printf(
				'<li><span class="swph-widget__name">%1$s</span><span class="swph-widget__num">%2$s</span></li>',
				'ip' === $row[2] ? '<code>' . esc_html( $row[0] ) . '</code>' : esc_html( $row[0] ),
				esc_html( number_format_i18n( (int) $row[1] ) )
			);
		}
		echo '</ul></div>';
	}

	/**
	 * Open checks, each linking to its place on the dashboard screen.
	 *
	 * @param array[] $top   Checks from the saved result.
	 * @param string  $url   Security dashboard URL.
	 * @param bool    $proof Whether the firewall panel is shown (then only to-dos are listed, under a heading).
	 */
	private static function checks_list( array $top, string $url, bool $proof ): void {
		if ( array() === $top ) {
			return;
		}
		$labels = array(
			Checks::FAIL => __( 'To do', 'baltoro-secure-my-site' ),
			Checks::WARN => __( 'Suggested', 'baltoro-secure-my-site' ),
		);
		if ( $proof ) {
			echo '<h3 class="swph-widget__label">' . esc_html__( 'To do', 'baltoro-secure-my-site' ) . '</h3>';
		}
		echo '<ul class="swph-widget__list">';
		foreach ( $top as $check ) {
			$status = (string) $check['status'];
			printf(
				'<li><a href="%1$s"><span class="swph-widget__title">%2$s</span><span class="swph-chip swph-chip--%3$s">%4$s</span><span class="swph-widget__go" aria-hidden="true"></span></a></li>',
				esc_url( $url . '#swph-group-' . sanitize_html_class( (string) $check['group'] ) ),
				esc_html( (string) $check['title'] ),
				esc_attr( $status ),
				esc_html( $labels[ $status ] ?? '' )
			);
		}
		echo '</ul>';
	}

	/**
	 * Buttons, when the score was worked out, and "Recheck now".
	 *
	 * @param int    $todo  Checks to do.
	 * @param int    $warn  Suggestions.
	 * @param string $url   Security dashboard URL.
	 * @param bool   $proof Whether the firewall panel is shown.
	 * @param int    $when  When the score was worked out.
	 */
	private static function footer( int $todo, int $warn, string $url, bool $proof, int $when ): void {
		echo '<div class="swph-widget__footer"><div class="swph-widget__actions">';
		if ( $proof && 0 === $todo ) {
			printf(
				'<a class="button button-primary" href="%1$s" data-testid="swph-widget-firewall">%2$s</a>',
				esc_url( Page::url( Page::FIREWALL ) ),
				esc_html__( 'Open the firewall', 'baltoro-secure-my-site' )
			);
			printf(
				'<a class="button" href="%1$s" data-testid="swph-widget-open">%2$s</a>',
				esc_url( $url ),
				$warn > 0
					/* translators: %d: number of suggestions. */
					? esc_html( sprintf( _n( '%d suggestion', '%d suggestions', $warn, 'baltoro-secure-my-site' ), $warn ) )
					: esc_html__( 'Security dashboard', 'baltoro-secure-my-site' )
			);
		} else {
			printf(
				'<a class="button%1$s" href="%2$s" data-testid="swph-widget-open">%3$s</a>',
				$todo > 0 ? ' button-primary' : '',
				esc_url( $url ),
				$todo + $warn > 0 ? esc_html__( 'Fix them now', 'baltoro-secure-my-site' ) : esc_html__( 'Open the security dashboard', 'baltoro-secure-my-site' )
			);
			if ( ! Firewall::active() && Settings::module_enabled( 'firewall' ) ) {
				printf(
					'<a class="button" href="%1$s" data-testid="swph-widget-firewall">%2$s</a>',
					esc_url( Page::url( Page::FIREWALL ) ),
					esc_html__( 'Turn on the firewall', 'baltoro-secure-my-site' )
				);
			}
		}
		echo '</div>';

		echo '<form class="swph-widget__checked" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		printf(
			'<span>%1$s <time datetime="%2$s" title="%3$s">%4$s</time></span>',
			esc_html__( 'Score checked', 'baltoro-secure-my-site' ),
			esc_attr( gmdate( 'c', $when ) ),
			esc_attr( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $when ) ),
			esc_html(
				time() - $when < MINUTE_IN_SECONDS
					? __( 'just now', 'baltoro-secure-my-site' )
					/* translators: %s: time since, such as "5 mins". */
					: sprintf( __( '%s ago', 'baltoro-secure-my-site' ), human_time_diff( $when ) )
			)
		);
		echo '<input type="hidden" name="action" value="' . esc_attr( self::RECHECK ) . '">';
		wp_nonce_field( self::RECHECK );
		echo '<button type="submit" class="button-link" data-testid="swph-widget-recheck">' . esc_html__( 'Recheck now', 'baltoro-secure-my-site' ) . '</button>';
		echo '</form>';
		echo '</div>';
	}
}
