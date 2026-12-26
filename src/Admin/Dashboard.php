<?php
/**
 * The Security dashboard: score, checks, one-click fixes, and the setup screen.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Connect\Connect;
use SWPH\Connect\Screen;
use SWPH\Firewall\Firewall;
use SWPH\Firewall\SelfCheck;
use SWPH\Hardening\Fixes;
use SWPH\Hardening\Htaccess;
use SWPH\Hardening\Permissions;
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
		ThemesCleanup::register();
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
		} elseif ( 'themes' === $view ) {
			ThemesCleanup::render();
		} else {
			$this->render_dashboard();
		}
		echo '</div>';
	}

	/**
	 * Score badge.
	 *
	 * @param int    $score Score.
	 * @param string $extra Extra class, such as 'swph-score--before'.
	 */
	public static function badge( int $score, string $extra = '' ): void {
		$tone  = $score >= 80 ? 'good' : ( $score >= 60 ? 'fair' : 'poor' );
		$value = max( 0, min( 100, $score ) );
		printf(
			'<div class="swph-score swph-score--%1$s %5$s" role="img" aria-label="%2$s" data-testid="swph-score" data-score="%3$d">'
			. '<svg class="swph-score__gauge" viewBox="0 0 120 120" aria-hidden="true" focusable="false">'
			. '<circle class="swph-score__track" cx="60" cy="60" r="52" />'
			. '<circle class="swph-score__arc" cx="60" cy="60" r="52" pathLength="100" stroke-dasharray="%6$d 100" transform="rotate(-90 60 60)" />'
			. '</svg>'
			. '<span class="swph-score__num" aria-hidden="true">%3$d</span><span class="swph-score__label" aria-hidden="true">%4$s</span></div>',
			esc_attr( $tone ),
			/* translators: 1: score out of 100, 2: rating such as "Good". */
			esc_attr( sprintf( __( 'Security score %1$d out of 100: %2$s', 'baltoro-secure-my-site' ), $score, Score::label( $score ) ) ),
			(int) $score,
			esc_html( Score::label( $score ) ),
			esc_attr( $extra ),
			(int) $value
		);
	}

	/**
	 * Status words. A check that needs work has a title that names the problem
	 * ("The file editor is on"), see Checks::when_open().
	 *
	 * @return array<string,string>
	 */
	private static function status_labels(): array {
		return array(
			Checks::FAIL => __( 'To do', 'baltoro-secure-my-site' ),
			Checks::WARN => __( 'Suggested', 'baltoro-secure-my-site' ),
			Checks::PASS => __( 'Done', 'baltoro-secure-my-site' ),
			Checks::INFO => __( 'Info', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * The dashboard.
	 */
	private function render_dashboard(): void {
		$checks = Checks::all();
		$score  = Score::of( $checks );
		$counts = Score::counts( $checks );
		// This is a full check, so the dashboard widget can show it too.
		Widget::store( $checks );

		echo '<h1>' . esc_html__( 'Dashboard', 'baltoro-secure-my-site' ) . '</h1>';
		Page::render_flash();

		$todo = (int) $counts[ Checks::FAIL ];
		$warn = (int) $counts[ Checks::WARN ];
		if ( $todo > 0 ) {
			/* translators: %d: number of checks to do. */
			$headline = sprintf( _n( '%d thing to do', '%d things to do', $todo, 'baltoro-secure-my-site' ), $todo );
		} elseif ( $warn > 0 ) {
			$headline = __( 'The essentials are done', 'baltoro-secure-my-site' );
		} else {
			$headline = __( 'Every check is done', 'baltoro-secure-my-site' );
		}

		echo '<div class="swph-summary" data-testid="swph-summary">';
		self::badge( $score );
		echo '<div class="swph-summary__body">';
		echo '<p class="swph-summary__headline">' . esc_html( $headline ) . '</p>';
		printf(
			'<p class="swph-summary__text">%s</p>',
			esc_html(
				sprintf(
					/* translators: 1: checks to do, 2: suggestions, 3: checks done. */
					__( '%1$d to do, %2$d suggested, %3$d done. The list starts with what matters most.', 'baltoro-secure-my-site' ),
					$todo,
					$warn,
					(int) $counts[ Checks::PASS ]
				)
			)
		);
		echo '<p class="swph-summary__actions">';
		if ( ! get_option( self::SETUP_DONE ) ) {
			printf( '<a class="button button-primary" href="%s" data-testid="swph-run-setup">%s</a>', esc_url( self::setup_url() ), esc_html__( 'Run the 1-minute setup', 'baltoro-secure-my-site' ) );
		} else {
			printf( '<a class="button" href="%s" data-testid="swph-run-setup">%s</a>', esc_url( self::setup_url() ), esc_html__( 'Run the setup again', 'baltoro-secure-my-site' ) );
		}
		printf( '<a href="%s">%s</a>', esc_url( Page::url( Page::HARDENING ) ), esc_html__( 'See every hardening switch', 'baltoro-secure-my-site' ) );
		echo '</p></div></div>';
		Screen::card();

		$fixes = Fixes::all();
		$order = array(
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
			$open = array_values(
				array_filter(
					$rows,
					static function ( $check ) {
						return Checks::PASS !== $check['status'];
					}
				)
			);
			$done = array_slice( $rows, count( $open ) );
			$id   = 'swph-group-' . sanitize_html_class( (string) $group );

			echo '<section class="swph-group' . ( array() === $open ? ' swph-group--clear' : '' ) . '" aria-labelledby="' . esc_attr( $id ) . '" data-testid="swph-group-' . esc_attr( (string) $group ) . '">';
			echo '<h2 id="' . esc_attr( $id ) . '">' . esc_html( $title ) . '</h2>';
			if ( array() !== $open ) {
				$this->check_table( $open, $fixes, $title );
			}
			if ( array() !== $done ) {
				/* translators: %d: number of checks. */
				echo '<details class="swph-done"><summary>' . esc_html( sprintf( _n( '%d check done', '%d checks done', count( $done ), 'baltoro-secure-my-site' ), count( $done ) ) ) . '</summary>';
				$this->check_table( $done, $fixes, $title );
				echo '</details>';
			}
			echo '</section>';
		}
	}

	/**
	 * One table of checks.
	 *
	 * @param array[] $rows    Checks.
	 * @param array   $fixes   Fixes::all().
	 * @param string  $caption Group title, for screen readers.
	 */
	private function check_table( array $rows, array $fixes, string $caption ): void {
		$labels = self::status_labels();
		echo '<table class="widefat striped swph-checks"><caption class="screen-reader-text">' . esc_html( $caption ) . '</caption><tbody>';
		foreach ( $rows as $check ) {
			$status = (string) $check['status'];
			$title  = (string) $check['title'];
			echo '<tr data-testid="swph-check" data-status="' . esc_attr( $status ) . '">';
			echo '<td class="swph-checks__status"><span class="swph-pill swph-pill--' . esc_attr( $status ) . '">' . esc_html( $labels[ $status ] ?? $status ) . '</span></td>';
			echo '<th scope="row" class="swph-checks__title">' . esc_html( $title );
			if ( '' !== (string) $check['detail'] && Checks::PASS !== $status ) {
				echo '<span class="description">' . esc_html( (string) $check['detail'] ) . '</span>';
			}
			$more = Checks::PASS !== $status && ! empty( $check['topic'] ) ? ' ' . Help::more( (string) $check['topic'], $title, '', 'dashboard' ) : '';
			if ( '' !== (string) $check['help'] || '' !== $more ) {
				echo '<span class="swph-help">' . esc_html( (string) $check['help'] ) . $more . '</span>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $more is escaped in Help::more().
			}
			echo '</th><td class="swph-checks__action">';
			$fix  = $check['fix'];
			$link = isset( $check['link'] ) && is_array( $check['link'] ) ? $check['link'] : array();
			if ( 'header_hsts' === $fix ) {
				// Browsers keep HSTS for a year, so it is switched on next to its warning, not in one click.
				$this->action_link( Page::url( Page::HARDENING ) . '#swph-headers', __( 'Review', 'baltoro-secure-my-site' ), $title );
			} elseif ( is_string( $fix ) && isset( $fixes[ $fix ] ) && $fixes[ $fix ]['available'] ) {
				$words = array(
					'core_scan'   => __( 'Check now', 'baltoro-secure-my-site' ),
					'mu_review'   => __( 'Mark as reviewed', 'baltoro-secure-my-site' ),
					'firewall_on' => __( 'Turn on', 'baltoro-secure-my-site' ),
				);
				$this->fix_button( $fix, $words[ $fix ] ?? __( 'Fix', 'baltoro-secure-my-site' ), $title );
			} elseif ( isset( $link['url'], $link['label'] ) ) {
				$this->action_link( (string) $link['url'], (string) $link['label'], '' );
			} elseif ( Checks::FAIL === $status || Checks::WARN === $status ) {
				echo '<span class="swph-checks__manual">' . esc_html__( 'Fix by hand', 'baltoro-secure-my-site' ) . '</span>';
			} elseif ( isset( $check['undo'], $fixes[ $check['undo'] ] ) && $fixes[ $check['undo'] ]['available'] ) {
				$this->fix_button( (string) $check['undo'], __( 'Undo', 'baltoro-secure-my-site' ), $title );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * A button-styled link in the action column.
	 *
	 * @param string $url   Address.
	 * @param string $label Visible text.
	 * @param string $about Check title, read after the label by screen readers.
	 */
	private function action_link( string $url, string $label, string $about ): void {
		printf(
			'<a class="button" href="%1$s" data-testid="swph-check-link">%2$s%3$s</a>',
			esc_url( $url ),
			esc_html( $label ),
			'' === $about ? '' : '<span class="screen-reader-text">: ' . esc_html( $about ) . '</span>'
		);
	}

	/**
	 * A one-click fix button.
	 *
	 * @param string $fix   Fix ID.
	 * @param string $label Button text.
	 * @param string $about Check title, read after the label by screen readers.
	 */
	private function fix_button( string $fix, string $label, string $about = '' ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="swph_fix" /><input type="hidden" name="fix" value="' . esc_attr( $fix ) . '" />';
		wp_nonce_field( 'swph_fix_' . $fix );
		echo '<button type="submit" class="button" data-testid="swph-fix" data-fix="' . esc_attr( $fix ) . '">' . esc_html( $label );
		if ( '' !== $about ) {
			echo '<span class="screen-reader-text">: ' . esc_html( $about ) . '</span>';
		}
		echo '</button></form>';
	}

	/**
	 * Apply one fix from the dashboard.
	 */
	public function handle_fix(): void {
		Page::guard();
		$fix = isset( $_POST['fix'] ) ? sanitize_key( wp_unslash( $_POST['fix'] ) ) : '';
		check_admin_referer( 'swph_fix_' . $fix );
		$result = Fixes::apply( $fix );
		$notes  = array(
			'close_files'         => __( 'Done. Only your site\'s own account and its server group can change those files now. Your score is updated below.', 'baltoro-secure-my-site' ),
			'protect_config'      => __( 'Done. Your site still loads, and your score is updated below. To undo this, open the finished checks under WordPress settings and files.', 'baltoro-secure-my-site' ),
			'protect_config_undo' => __( 'The old permissions are back.', 'baltoro-secure-my-site' ),
		);
		Page::flash( is_wp_error( $result ) ? array( Permissions::partly_done( $result ) ? 'warning' : 'error' => $result->get_error_message() ) : array( 'success' => $notes[ $fix ] ?? __( 'Done. Your score is updated below.', 'baltoro-secure-my-site' ) ) );
		wp_safe_redirect( Page::url( Page::SLUG ) );
		exit;
	}

	/**
	 * Fixes the setup screen offers on this site, each with the group of the
	 * check it fixes.
	 *
	 * @return array<string,array>
	 */
	private function offered(): array {
		$failing = array();
		foreach ( Checks::all() as $check ) {
			if ( Checks::PASS !== $check['status'] && is_string( $check['fix'] ) && ! isset( $failing[ $check['fix'] ] ) ) {
				$failing[ $check['fix'] ] = (string) $check['group'];
			}
		}
		$out = array();
		foreach ( Fixes::all() as $id => $fix ) {
			if ( $fix['available'] && isset( $failing[ $id ] ) && ! in_array( $id, array( 'mu_review', 'core_scan', 'xmlrpc_off' ), true ) ) {
				$out[ $id ] = $fix + array( 'group' => $failing[ $id ] );
			}
		}
		return $out;
	}

	/**
	 * The setup screen.
	 */
	private function render_setup(): void {
		// Connect comes first, once: until the admin allows or skips it.
		if ( Connect::should_offer() ) {
			echo '<h1>' . esc_html__( 'Set up Baltoro Secure My Site', 'baltoro-secure-my-site' ) . '</h1>';
			Page::render_flash();
			Screen::optin( 'setup', 'setup' );
			return;
		}
		echo '<h1>' . esc_html__( 'Secure your site in one step', 'baltoro-secure-my-site' ) . '</h1>';
		Page::render_flash();
		$score = Score::of( Checks::all() );

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$before  = isset( $_GET['before'] ) ? absint( $_GET['before'] ) : null;
		$offered = $this->offered();

		echo '<div class="swph-summary" data-testid="swph-summary"><div class="swph-scores">';
		if ( null !== $before && $before !== $score ) {
			self::badge( $before, 'swph-score--before' );
			echo '<svg class="swph-arrow" width="24" height="24" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4 12h15m-6-6 6 6-6 6" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
		}
		self::badge( $score );
		echo '</div><div class="swph-summary__body">';
		if ( null !== $before && $before !== $score ) {
			/* translators: 1: score before, 2: score now. */
			echo '<p class="swph-summary__headline">' . esc_html( sprintf( __( 'Your score went from %1$d to %2$d.', 'baltoro-secure-my-site' ), $before, $score ) ) . '</p>';
		} elseif ( array() === $offered ) {
			echo '<p class="swph-summary__headline">' . esc_html__( 'All the safe settings are on.', 'baltoro-secure-my-site' ) . '</p>';
		} else {
			/* translators: %d: number of settings. */
			echo '<p class="swph-summary__headline">' . esc_html( sprintf( _n( '%d safe setting is ready to turn on', '%d safe settings are ready to turn on', count( $offered ), 'baltoro-secure-my-site' ), count( $offered ) ) ) . '</p>';
		}
		if ( array() !== $offered ) {
			echo '<p class="swph-summary__text">' . esc_html__( 'These settings are safe for almost every site. Untick any you are unsure about; you can change each one later under Baltoro Security > Hardening.', 'baltoro-secure-my-site' ) . '</p>';
		}
		if ( SelfCheck::started_on() && Firewall::active() && 'on' === Firewall::mode() ) {
			echo '<p class="swph-summary__text" data-testid="swph-setup-firewall">' . esc_html__( 'The firewall is already on and blocking attacks. You can switch it to watch-only under Baltoro Security > Firewall.', 'baltoro-secure-my-site' ) . '</p>';
		}
		echo '</div></div>';

		if ( array() !== $offered ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-testid="swph-setup-form">';
			echo '<input type="hidden" name="action" value="swph_setup" /><input type="hidden" name="before" value="' . esc_attr( (string) $score ) . '" />';
			wp_nonce_field( 'swph_setup' );
			foreach ( Checks::groups() as $group => $title ) {
				$items = array_filter(
					$offered,
					static function ( $fix ) use ( $group ) {
						return $group === $fix['group'];
					}
				);
				if ( array() === $items ) {
					continue;
				}
				echo '<fieldset class="swph-setup"><legend>' . esc_html( $title ) . '</legend>';
				foreach ( $items as $id => $fix ) {
					$note = '';
					if ( $fix['writes'] ) {
						$note = __( 'Changes a file. Undone automatically if the site stops loading.', 'baltoro-secure-my-site' );
					} elseif ( 'close_files' === $id ) {
						$note = __( 'WordPress keeps its own access. If you upload with a separate FTP account, check afterwards that it still works.', 'baltoro-secure-my-site' );
					} elseif ( 'header_hsts' === $id ) {
						$note = __( 'Browsers remember this for a year. Leave it off unless every page and subdomain works over HTTPS.', 'baltoro-secure-my-site' );
					}
					printf(
						'<label><input type="checkbox" name="fixes[]" value="%1$s" %2$s data-testid="swph-setup-fix" /> %3$s%4$s</label>',
						esc_attr( $id ),
						checked( $fix['recommended'], true, false ),
						esc_html( $fix['label'] ),
						'' === $note ? '' : ' <span class="description">' . esc_html( $note ) . '</span>'
					);
				}
				echo '</fieldset>';
			}
			if ( Htaccess::litespeed() && Htaccess::available() ) {
				echo '<p class="description">' . esc_html( Htaccess::restart_note() ) . '</p>';
			}
			submit_button( __( 'Turn on the ticked settings', 'baltoro-secure-my-site' ), 'primary', 'submit', true, array( 'data-testid' => 'swph-setup-apply' ) );
			echo '</form>';
		}

		echo '<h2>' . esc_html__( 'Then two steps only you can do', 'baltoro-secure-my-site' ) . '</h2><ol class="swph-steps">';
		$me      = wp_get_current_user();
		$has_app = null !== \SWPH\TwoFactor\Account::totp_secret( (int) $me->ID );
		$this->step(
			__( 'Set up an authenticator app for your own account, so a stolen password is not enough to log in.', 'baltoro-secure-my-site' ),
			$has_app,
			admin_url( 'profile.php#swph-2fa' ),
			__( 'Set up the app', 'baltoro-secure-my-site' )
		);
		if ( ! is_multisite() ) {
			$this->step(
				__( 'Turn on approvals, so new admin accounts need your OK before they work.', 'baltoro-secure-my-site' ),
				class_exists( 'SWPH_Gate_Enforcer', false ) && \SWPH_Gate_Enforcer::armed(),
				Page::url( 'swph-approvals' ),
				__( 'Turn on approvals', 'baltoro-secure-my-site' )
			);
		}
		echo '</ol>';
		printf( '<p><a class="button" href="%s" data-testid="swph-go-dashboard">%s</a></p>', esc_url( Page::url( Page::SLUG ) ), esc_html__( 'Go to the dashboard', 'baltoro-secure-my-site' ) );
	}

	/**
	 * One step in the "only you can do" list.
	 *
	 * @param string $text  What the step is.
	 * @param bool   $done  Whether it is done.
	 * @param string $url   Where to do it.
	 * @param string $label Button text.
	 */
	private function step( string $text, bool $done, string $url, string $label ): void {
		echo '<li><p class="swph-steps__text">' . esc_html( $text ) . '</p>';
		if ( $done ) {
			echo '<span class="swph-steps__done">' . esc_html__( 'Done', 'baltoro-secure-my-site' ) . '</span>';
		} else {
			printf( '<a class="button" href="%s">%s</a>', esc_url( $url ), esc_html( $label ) );
		}
		echo '</li>';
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
		$partly  = '';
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
			if ( Permissions::partly_done( $result ) ) {
				$partly = $offered[ $id ]['label'] . ': ' . $result->get_error_message();
			} elseif ( is_wp_error( $result ) ) {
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
		$flash = array() === $errors ? array( 'success' => __( 'Your settings are on.', 'baltoro-secure-my-site' ) ) : array( 'error' => implode( ' ', $errors ) );
		if ( '' !== $partly ) {
			$flash['warning'] = $partly;
		}
		Page::flash( $flash );
		wp_safe_redirect( add_query_arg( 'before', $before, self::setup_url() ) );
		exit;
	}
}
