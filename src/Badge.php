<?php
/**
 * Makes the plugin recognisable: a generator tag for technology checkers, and
 * an optional footer badge for visitors.
 *
 * @package SWPH
 */

namespace SWPH;

use SWPH\Admin\Page;

defined( 'ABSPATH' ) || exit;

/**
 * - The generator meta tag is always printed, as WooCommerce, Elementor and
 *   Site Kit do, so tools such as Wappalyzer can recognise the plugin (owner's
 *   decision, 21 Dec 2026). The swph_generator_tag filter turns it off.
 * - The footer badge is visible and links to us, so it stays off until the site
 *   owner turns it on (WordPress.org guideline 10). Its image is loaded from
 *   this plugin's folder, which is what most plugin detectors look for.
 *
 * Neither one ever gives away the version, the settings or the Pro add-on.
 * They print on public pages only, not on the login page.
 */
final class Badge implements Module {

	/**
	 * What the generator tag says. Detection tools match this text: don't change it.
	 */
	const NAME = 'Baltoro Secure My Site';

	/**
	 * Where the badge links.
	 */
	const LINK = 'https://baltorotech.com/plugins/baltoro-secure-my-site/?utm_source=badge&utm_medium=free';

	/**
	 * Form action.
	 */
	const ACTION = 'swph_badge';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'swph_setting_defaults', array( __CLASS__, 'defaults' ) );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'save' ) );
		add_action( 'wp_head', array( __CLASS__, 'generator' ) );
		if ( Settings::get( 'show_badge', false ) ) {
			add_action( 'wp_footer', array( __CLASS__, 'badge' ) );
		}
	}

	/**
	 * Setting defaults: the badge is off, for new sites and for updates.
	 *
	 * @param array $defaults Defaults.
	 */
	public static function defaults( array $defaults ): array {
		return array_merge(
			$defaults,
			array(
				'show_badge' => false,
			)
		);
	}

	/**
	 * Print the generator tag.
	 */
	public static function generator(): void {
		/**
		 * Filters whether to print the generator tag that names this plugin.
		 *
		 * @param bool $show Default true.
		 */
		if ( ! apply_filters( 'swph_generator_tag', true ) ) {
			return;
		}
		echo '<meta name="generator" content="' . esc_attr( self::NAME ) . '" />' . "\n";
	}

	/**
	 * Print the footer badge.
	 */
	public static function badge(): void {
		echo '<div class="swph-badge" style="padding:16px;text-align:center"><a href="' . esc_url( self::LINK ) . '" rel="nofollow noopener" style="display:inline-block">' . self::image() . '</a></div>' . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in image().
	}

	/**
	 * The badge image.
	 */
	private static function image(): string {
		return sprintf(
			'<img src="%1$s" alt="%2$s" width="208" height="44" />',
			esc_url( plugins_url( 'assets/img/badge.svg', SWPH_FILE ) ),
			esc_attr__( 'Security by Baltoro Secure My Site', 'baltoro-secure-my-site' )
		);
	}

	/**
	 * The section on the Settings page.
	 */
	public static function settings_section(): void {
		echo '<h2 id="swph-badge">' . esc_html__( 'Footer badge', 'baltoro-secure-my-site' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Off unless you turn it on. It doesn\'t make your site safer or change your security score. Every visitor sees which security plugin you use.', 'baltoro-secure-my-site' ) . '</p>';
		if ( Settings::is_network() ) {
			echo '<p class="description">' . esc_html__( 'This applies to every site in the network.', 'baltoro-secure-my-site' ) . '</p>';
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION ) . '" />';
		wp_nonce_field( self::ACTION );
		echo '<table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Badge', 'baltoro-secure-my-site' ) . '</th><td>';
		printf(
			'<label><input type="checkbox" name="show_badge" value="1" %1$s data-testid="swph-show-badge" /> %2$s</label>',
			checked( (bool) Settings::get( 'show_badge', false ), true, false ),
			esc_html__( 'Show this badge at the bottom of every public page, with a link to baltorotech.com', 'baltoro-secure-my-site' )
		);
		echo '<p style="margin-top:8px">' . self::image() . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in image().
		echo '<p class="description">' . esc_html__( 'If you use a caching plugin, clear its cache after changing this.', 'baltoro-secure-my-site' ) . '</p>';
		echo '</td></tr></table>';
		submit_button( __( 'Save', 'baltoro-secure-my-site' ), 'primary', 'submit', true, array( 'data-testid' => 'swph-badge-save' ) );
		echo '</form>';
	}

	/**
	 * Save the badge switch.
	 */
	public static function save(): void {
		Page::guard();
		check_admin_referer( self::ACTION );
		Settings::set( 'show_badge', ! empty( $_POST['show_badge'] ) );
		wp_safe_redirect( add_query_arg( 'swph_saved', '1', Page::url( Page::SETTINGS ) . '#swph-badge' ) );
		exit;
	}
}
