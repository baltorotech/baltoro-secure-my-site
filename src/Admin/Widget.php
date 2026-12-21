<?php
/**
 * Security score widget on the WordPress dashboard.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Module;
use SWPH\Settings;
use SWPH\Score\Checks;
use SWPH\Score\Score;

defined( 'ABSPATH' ) || exit;

/**
 * Shows the score and the few things that matter most, with a way to the
 * Security page. Read-only, no outside requests, and hidden from anyone who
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
	 * The last check, running it again when it is missing or stale.
	 *
	 * @param bool $fresh Run the checks now whatever the cache holds.
	 * @return array{score:int,counts:array<string,int>,top:array[],time:int}
	 */
	public static function result( bool $fresh = false ): array {
		$cached = $fresh ? false : get_site_transient( self::CACHE );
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
		set_site_transient( self::CACHE, $result, self::TTL );
		return $result;
	}

	/**
	 * Drop the saved result when one of our options changes.
	 *
	 * @param string $option Option name.
	 */
	public static function maybe_flush( $option ): void {
		if ( 0 === strpos( (string) $option, 'swph_' ) ) {
			delete_site_transient( self::CACHE );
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
		wp_add_dashboard_widget( self::ID, Brand::NAME, array( $this, 'render' ) );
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
		$when   = (int) $result['time'];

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

		echo '<div class="swph swph-widget" data-testid="swph-widget">';
		echo '<div class="swph-widget__panel">';
		Dashboard::badge( $score, 'swph-score--compact' );
		echo '<div class="swph-widget__summary">';
		echo '<p class="swph-widget__headline">' . esc_html( $headline ) . '</p>';
		echo '<p class="swph-widget__text">' . esc_html( $text ) . '</p>';
		echo '</div></div>';

		if ( array() !== $top ) {
			$labels = array(
				Checks::FAIL => __( 'To do', 'baltoro-secure-my-site' ),
				Checks::WARN => __( 'Suggested', 'baltoro-secure-my-site' ),
			);
			echo '<ul class="swph-widget__list">';
			foreach ( $top as $check ) {
				$status = (string) $check['status'];
				printf(
					'<li><a href="%1$s"><span class="swph-widget__title">%2$s</span><span class="swph-chip swph-chip--%3$s">%4$s</span><span class="swph-widget__go" aria-hidden="true"></span></a></li>',
					esc_url( $url . '#swph-group-' . sanitize_html_class( (string) $check['group'] ) ),
					esc_html( (string) $check['title'] ),
					esc_attr( $status ),
					esc_html( $labels[ $status ] )
				);
			}
			echo '</ul>';
		}

		echo '<div class="swph-widget__footer">';
		$more = $todo + $warn;
		printf(
			'<a class="button%1$s" href="%2$s" data-testid="swph-widget-open">%3$s</a>',
			$todo > 0 ? ' button-primary' : '',
			esc_url( $url ),
			$more > 0 ? esc_html__( 'Fix them now', 'baltoro-secure-my-site' ) : esc_html__( 'Open the security dashboard', 'baltoro-secure-my-site' )
		);

		// When the score was worked out, and a way to work it out again.
		echo '<form class="swph-widget__checked" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		printf(
			'<span>%1$s <time datetime="%2$s" title="%3$s">%4$s</time></span>',
			esc_html__( 'Last checked', 'baltoro-secure-my-site' ),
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
}
