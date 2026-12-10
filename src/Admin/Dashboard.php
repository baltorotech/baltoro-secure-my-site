<?php
/**
 * The Security dashboard: score, checks, one-click fixes, and the setup screen.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Hardening\Fixes;
use SWPH\Hardening\Htaccess;
use SWPH\Score\Checks;
use SWPH\Score\Score;

defined( 'ABSPATH' ) || exit;

/**
 * Renders the main Security page and handles fix and setup forms.
 */
final class Dashboard {

	/**
	 * Option set once the owner has been through the setup screen.
	 */
	const SETUP_DONE = 'swph_setup_done';

	/**
	 * Register form handlers.
	 */
	public function register(): void {
		add_action( 'admin_post_swph_fix', array( $this, 'handle_fix' ) );
		add_action( 'admin_post_swph_setup', array( $this, 'handle_setup' ) );
		add_action( 'admin_init', array( $this, 'activation_redirect' ) );
	}

	/**
	 * After a single activation, open the setup screen once.
	 */
	public function activation_redirect(): void {
		// WP-CLI runs admin_init too, and a redirect there ends the command silently.
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ! get_option( 'swph_activation_redirect' ) ) {
			return;
		}
		delete_option( 'swph_activation_redirect' );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only check of core's bulk activation flag.
		if ( wp_doing_ajax() || is_network_admin() || isset( $_GET['activate-multi'] ) || get_option( self::SETUP_DONE ) || ! current_user_can( Page::capability() ) ) {
			return;
		}
		wp_safe_redirect( self::setup_url() );
		exit;
	}

	/**
	 * Address of the setup screen.
	 */
	public static function setup_url(): string {
		return add_query_arg( 'view', 'setup', Page::url( Page::SLUG ) );
	}

	/**
	 * Render the dashboard, or the setup screen.
	 */
	public function render(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$view = isset( $_GET['view'] ) ? sanitize_key( wp_unslash( $_GET['view'] ) ) : '';
		echo '<div class="wrap swph">';
		if ( 'setup' === $view ) {
			$this->render_setup();
		} else {
			$this->render_dashboard();
		}
		echo '</div>';
	}

	/**
	 * Score badge.
	 *
	 * @param int $score Score.
	 */
	private function badge( int $score ): void {
		$tone = $score >= 80 ? 'good' : ( $score >= 60 ? 'fair' : 'poor' );
		printf(
			'<div class="swph-score swph-score--%1$s" role="img" aria-label="%2$s"><span class="swph-score__num">%3$d</span><span class="swph-score__label">%4$s</span></div>',
			esc_attr( $tone ),
			/* translators: %d: score out of 100. */
			esc_attr( sprintf( __( 'Security score %d out of 100', 'baltoro-secure-my-site' ), $score ) ),
			(int) $score,
			esc_html( Score::label( $score ) )
		);
	}

	/**
	 * The dashboard.
	 */
	private function render_dashboard(): void {
		$checks = Checks::all();
		$score  = Score::of( $checks );
		$counts = Score::counts( $checks );

		echo '<h1>' . esc_html__( 'Security', 'baltoro-secure-my-site' ) . '</h1>';
		Page::render_flash();

		echo '<div class="swph-summary">';
		$this->badge( $score );
		echo '<div>';
		printf(
			'<p class="swph-summary__text">%s</p>',
			esc_html(
				sprintf(
					/* translators: 1: passed checks, 2: warnings, 3: problems. */
					__( '%1$d checks passed, %2$d to improve, %3$d problems.', 'baltoro-secure-my-site' ),
					$counts[ Checks::PASS ],
					$counts[ Checks::WARN ],
					$counts[ Checks::FAIL ]
				)
			)
		);
		if ( ! get_option( self::SETUP_DONE ) ) {
			printf( '<p><a class="button button-primary" href="%s">%s</a></p>', esc_url( self::setup_url() ), esc_html__( 'Run the 1-minute setup', 'baltoro-secure-my-site' ) );
		} else {
			printf( '<p><a href="%s">%s</a></p>', esc_url( self::setup_url() ), esc_html__( 'Run the setup again', 'baltoro-secure-my-site' ) );
		}
		echo '</div></div>';

		$fixes  = Fixes::all();
		$labels = array(
			Checks::PASS => __( 'Passed', 'baltoro-secure-my-site' ),
			Checks::WARN => __( 'Improve', 'baltoro-secure-my-site' ),
			Checks::FAIL => __( 'Problem', 'baltoro-secure-my-site' ),
			Checks::INFO => __( 'Info', 'baltoro-secure-my-site' ),
		);
		$order  = array(
			Checks::FAIL => 0,
			Checks::WARN => 1,
			Checks::INFO => 2,
			Checks::PASS => 3,
		);
		foreach ( Checks::groups() as $group => $title ) {
			$rows = array_values(
				array_filter(
					$checks,
					static function ( $check ) use ( $group ) {
						return $group === $check['group'];
					}
				)
			);
			if ( array() === $rows ) {
				continue;
			}
			usort(
				$rows,
				static function ( $a, $b ) use ( $order ) {
					return ( $order[ $a['status'] ] ?? 9 ) <=> ( $order[ $b['status'] ] ?? 9 );
				}
			);
			echo '<h2>' . esc_html( $title ) . '</h2><table class="widefat striped swph-checks"><tbody>';
			foreach ( $rows as $check ) {
				$status = (string) $check['status'];
				echo '<tr><td class="swph-checks__status"><span class="swph-pill swph-pill--' . esc_attr( $status ) . '">' . esc_html( $labels[ $status ] ?? $status ) . '</span></td>';
				echo '<td><strong>' . esc_html( (string) $check['title'] ) . '</strong>';
				if ( '' !== (string) $check['detail'] && Checks::PASS !== $status ) {
					echo '<br /><span class="description">' . esc_html( (string) $check['detail'] ) . '</span>';
				}
				if ( '' !== (string) $check['help'] ) {
					echo '<br /><span class="swph-help">' . esc_html( (string) $check['help'] ) . '</span>';
				}
				echo '</td><td class="swph-checks__action">';
				$fix = $check['fix'];
				if ( is_string( $fix ) && isset( $fixes[ $fix ] ) && $fixes[ $fix ]['available'] ) {
					$this->fix_button( $fix, 'core_scan' === $fix ? __( 'Check now', 'baltoro-secure-my-site' ) : ( 'mu_review' === $fix ? __( 'Mark as reviewed', 'baltoro-secure-my-site' ) : __( 'Fix', 'baltoro-secure-my-site' ) ) );
				}
				echo '</td></tr>';
			}
			echo '</tbody></table>';
		}
		printf( '<p><a href="%s">%s</a></p>', esc_url( Page::url( Page::HARDENING ) ), esc_html__( 'See and change every hardening switch', 'baltoro-secure-my-site' ) );
	}

	/**
	 * A one-click fix button.
	 *
	 * @param string $fix   Fix ID.
	 * @param string $label Button text.
	 */
	private function fix_button( string $fix, string $label ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="swph_fix" /><input type="hidden" name="fix" value="' . esc_attr( $fix ) . '" />';
		wp_nonce_field( 'swph_fix_' . $fix );
		echo '<button type="submit" class="button">' . esc_html( $label ) . '</button></form>';
	}

	/**
	 * Apply one fix from the dashboard.
	 */
	public function handle_fix(): void {
		Page::guard();
		$fix = isset( $_POST['fix'] ) ? sanitize_key( wp_unslash( $_POST['fix'] ) ) : '';
		check_admin_referer( 'swph_fix_' . $fix );
		$result = Fixes::apply( $fix );
		Page::flash( is_wp_error( $result ) ? array( 'error' => $result->get_error_message() ) : array( 'success' => __( 'Done. Your score is updated below.', 'baltoro-secure-my-site' ) ) );
		wp_safe_redirect( Page::url( Page::SLUG ) );
		exit;
	}

	/**
	 * Fixes the setup screen offers on this site.
	 *
	 * @return array<string,array>
	 */
	private function offered(): array {
		$failing = array();
		foreach ( Checks::all() as $check ) {
			if ( Checks::PASS !== $check['status'] && is_string( $check['fix'] ) ) {
				$failing[ $check['fix'] ] = true;
			}
		}
		$out = array();
		foreach ( Fixes::all() as $id => $fix ) {
			if ( $fix['available'] && isset( $failing[ $id ] ) && ! in_array( $id, array( 'mu_review', 'core_scan', 'xmlrpc_off' ), true ) ) {
				$out[ $id ] = $fix;
			}
		}
		return $out;
	}

	/**
	 * The setup screen.
	 */
	private function render_setup(): void {
		echo '<h1>' . esc_html__( 'Secure your site in one step', 'baltoro-secure-my-site' ) . '</h1>';
		Page::render_flash();
		$score = Score::of( Checks::all() );

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$before = isset( $_GET['before'] ) ? absint( $_GET['before'] ) : null;
		echo '<div class="swph-summary">';
		if ( null !== $before && $before !== $score ) {
			$this->badge( $before );
			echo '<span class="swph-arrow" aria-hidden="true">&rarr;</span>';
		}
		$this->badge( $score );
		echo '</div>';

		$offered = $this->offered();
		if ( array() === $offered ) {
			echo '<p>' . esc_html__( 'All the safe settings are on.', 'baltoro-secure-my-site' ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'These settings are safe for almost every site. Untick any you are unsure about; you can change each one later under Security > Hardening.', 'baltoro-secure-my-site' ) . '</p>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="swph_setup" /><input type="hidden" name="before" value="' . esc_attr( (string) $score ) . '" />';
			wp_nonce_field( 'swph_setup' );
			echo '<fieldset class="swph-setup">';
			foreach ( $offered as $id => $fix ) {
				printf(
					'<label><input type="checkbox" name="fixes[]" value="%1$s" %2$s /> %3$s%4$s</label><br />',
					esc_attr( $id ),
					checked( $fix['recommended'], true, false ),
					esc_html( $fix['label'] ),
					$fix['writes'] ? ' <span class="description">' . esc_html__( '(changes a file; undone automatically if the site stops loading)', 'baltoro-secure-my-site' ) . '</span>' : ''
				);
			}
			echo '</fieldset>';
			submit_button( __( 'Apply', 'baltoro-secure-my-site' ) );
			echo '</form>';
		}

		echo '<h2>' . esc_html__( 'Two more steps that need you', 'baltoro-secure-my-site' ) . '</h2><ol>';
		printf( '<li><a href="%s">%s</a></li>', esc_url( admin_url( 'profile.php#swph-2fa' ) ), esc_html__( 'Set up an authenticator app for your own account.', 'baltoro-secure-my-site' ) );
		if ( ! is_multisite() ) {
			printf( '<li><a href="%s">%s</a></li>', esc_url( Page::url( 'swph-approvals' ) ), esc_html__( 'Turn on approvals, so new admins need your OK.', 'baltoro-secure-my-site' ) );
		}
		echo '</ol>';
		printf( '<p><a class="button" href="%s">%s</a></p>', esc_url( Page::url( Page::SLUG ) ), esc_html__( 'Go to the dashboard', 'baltoro-secure-my-site' ) );
	}

	/**
	 * Apply the fixes ticked on the setup screen.
	 */
	public function handle_setup(): void {
		Page::guard();
		check_admin_referer( 'swph_setup' );
		$chosen  = isset( $_POST['fixes'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['fixes'] ) ) : array();
		$before  = isset( $_POST['before'] ) ? absint( $_POST['before'] ) : 0;
		$offered = $this->offered();
		$errors  = array();
		$rules   = array();
		foreach ( $chosen as $id ) {
			if ( ! isset( $offered[ $id ] ) ) {
				continue;
			}
			// All .htaccess rules go in one write, so the site is checked once.
			if ( 0 === strpos( $id, 'htaccess_' ) ) {
				$rules[] = substr( $id, 9 );
				continue;
			}
			$result = Fixes::apply( $id );
			if ( is_wp_error( $result ) ) {
				$errors[] = $offered[ $id ]['label'] . ': ' . $result->get_error_message();
			}
		}
		if ( array() !== $rules ) {
			$result = Htaccess::apply( array_merge( Htaccess::active(), $rules ) );
			if ( is_wp_error( $result ) ) {
				$errors[] = __( 'Server rules', 'baltoro-secure-my-site' ) . ': ' . $result->get_error_message();
			}
		}
		update_option( self::SETUP_DONE, time(), false );
		Page::flash( array() === $errors ? array( 'success' => __( 'Your settings are on.', 'baltoro-secure-my-site' ) ) : array( 'error' => implode( ' ', $errors ) ) );
		wp_safe_redirect( add_query_arg( 'before', $before, self::setup_url() ) );
		exit;
	}
}
