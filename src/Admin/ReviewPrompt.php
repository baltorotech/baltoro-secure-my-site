<?php
/**
 * Asks once for a WordPress.org review, after the plugin has done something useful.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Malware\Scan;
use SWPH\Module;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * WordPress.org guideline 11: prompts stay small, rare and dismissible.
 *
 * - Only after a win: the owner turned an admin account away on the Approvals
 *   screen, or the security score reached 90.
 * - Never in the first week, never while a malware finding is open, and never
 *   next to the "what's new" notice.
 * - Once per site. Any of its buttons ends it for everyone, and so do 14 days.
 * - It asks for an honest review and gives nothing in return. Nothing is sent
 *   anywhere; the review link opens only when it is clicked.
 */
final class ReviewPrompt implements Module {

	/**
	 * Option, network-wide when the plugin is: win ('admin' or 'score'), shown (time first shown), done (time it ended).
	 */
	const OPTION = 'swph_review';

	/**
	 * Form action.
	 */
	const ACTION = 'swph_review';

	/**
	 * Where reviews are written.
	 */
	const URL = 'https://wordpress.org/support/plugin/baltoro-secure-my-site/reviews/#new-post';

	/**
	 * Score that counts as a win.
	 */
	const SCORE = 90;

	/**
	 * Days after install before it can show.
	 */
	const QUIET_DAYS = 7;

	/**
	 * Days it stays up once shown.
	 */
	const DAYS = 14;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( 'swph_gate_decision', array( __CLASS__, 'decided' ), 10, 2 );
		add_action( 'swph_score_checked', array( __CLASS__, 'scored' ) );
		add_action( 'admin_notices', array( __CLASS__, 'render' ), 20 );
		add_action( 'network_admin_notices', array( __CLASS__, 'render' ), 20 );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle' ) );
	}

	/**
	 * Remember that the owner turned an account away.
	 *
	 * @param int    $user_id  Account decided on, or 0 for a role.
	 * @param string $decision Decision.
	 */
	public static function decided( $user_id, $decision ): void {
		if ( (int) $user_id > 0 && 'deny' === $decision ) {
			self::save( array( 'win' => 'admin' ) );
		}
	}

	/**
	 * Remember that the score reached 90. A first win is kept.
	 *
	 * @param int $score Score out of 100.
	 */
	public static function scored( $score ): void {
		if ( (int) $score >= self::SCORE && empty( self::state()['win'] ) ) {
			self::save( array( 'win' => 'score' ) );
		}
	}

	/**
	 * The win to mention now: 'admin', 'score' or ''.
	 *
	 * @param int $now Unix time.
	 */
	public static function due( int $now ): string {
		$state = self::state();
		if ( ! empty( $state['done'] ) || $now - ProPromo::installed_at() < self::QUIET_DAYS * DAY_IN_SECONDS ) {
			return '';
		}
		$shown = (int) ( $state['shown'] ?? 0 );
		if ( $shown > 0 && $now - $shown > self::DAYS * DAY_IN_SECONDS ) {
			return '';
		}
		if ( '' !== WhatsNew::pending() || array() !== Scan::open_findings( Scan::last() ) || array() !== Scan::alarming_rows( Scan::last() ) ) {
			return '';
		}
		$win = (string) ( $state['win'] ?? '' );
		return in_array( $win, array( 'admin', 'score' ), true ) ? $win : '';
	}

	/**
	 * Show the notice.
	 */
	public static function render(): void {
		if ( ! current_user_can( Page::capability() ) || ! Page::notice_screen( array( 'dashboard' ) ) ) {
			return;
		}
		/**
		 * Filters whether the plugin may ask for a review, for example to hide it on client sites.
		 *
		 * @since 1.2.1
		 *
		 * @param bool $ask Whether to ask. Default true.
		 */
		if ( ! apply_filters( 'swph_review_prompt', true ) ) {
			return;
		}
		$now = time();
		$win = self::due( $now );
		if ( '' === $win ) {
			return;
		}
		if ( empty( self::state()['shown'] ) ) {
			self::save( array( 'shown' => $now ) );
		}
		$title = 'admin' === $win
			? __( 'You turned away an account that wanted admin powers.', 'baltoro-secure-my-site' )
			/* translators: %d: score out of 100. */
			: sprintf( __( 'Your site reached a security score of %d.', 'baltoro-secure-my-site' ), self::SCORE );
		echo '<div class="notice notice-info swph-review" data-testid="swph-review" data-win="' . esc_attr( $win ) . '">';
		echo '<p><strong>' . esc_html( $title ) . '</strong> ' . esc_html__( 'If Baltoro Secure My Site helped, an honest review on WordPress.org helps other site owners choose. We only ask once.', 'baltoro-secure-my-site' ) . '</p>';
		echo '<p style="display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px">';
		printf( '<a class="button button-primary" href="%1$s" target="_blank" rel="noopener" data-testid="swph-review-write">%2$s<span class="screen-reader-text"> %3$s</span></a>', esc_url( self::action_url( 'write' ) ), esc_html__( 'Write a review', 'baltoro-secure-my-site' ), esc_html__( '(opens WordPress.org in a new tab)', 'baltoro-secure-my-site' ) );
		printf( '<a href="%1$s" data-testid="swph-review-dismiss">%2$s</a>', esc_url( self::action_url( 'dismiss' ) ), esc_html__( 'No thanks', 'baltoro-secure-my-site' ) );
		echo '</p></div>';
	}

	/**
	 * End the prompt for good, then open the review page or go back.
	 */
	public static function handle(): void {
		Page::guard();
		check_admin_referer( self::ACTION );
		self::save( array( 'done' => time() ) );
		if ( isset( $_GET['do'] ) && 'write' === $_GET['do'] ) {
			wp_redirect( self::URL ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Fixed WordPress.org address.
			exit;
		}
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : ( Settings::is_network() ? network_admin_url() : admin_url() ) );
		exit;
	}

	/**
	 * Address of one of the buttons.
	 *
	 * @param string $what 'write' or 'dismiss'.
	 */
	private static function action_url( string $what ): string {
		return wp_nonce_url( admin_url( 'admin-post.php?action=' . self::ACTION . '&do=' . $what ), self::ACTION );
	}

	/**
	 * Stored state.
	 *
	 * @return array<string,mixed>
	 */
	private static function state(): array {
		$state = Settings::is_network() ? get_site_option( self::OPTION, array() ) : get_option( self::OPTION, array() );
		return is_array( $state ) ? $state : array();
	}

	/**
	 * Add to the stored state.
	 *
	 * @param array<string,mixed> $values Values to set.
	 */
	private static function save( array $values ): void {
		$state = array_merge( self::state(), $values );
		if ( Settings::is_network() ) {
			update_site_option( self::OPTION, $state );
		} else {
			update_option( self::OPTION, $state, false );
		}
	}
}
