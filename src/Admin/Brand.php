<?php
/**
 * The plugin's look inside wp-admin: logo, menu icon and the masthead that
 * frames every one of its screens.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Brand frame. Every screen in the plugin's menu, the Pro add-on's included,
 * opens with the same navy masthead: the shield logo, the plugin's name and
 * tabs for its screens. Everything below it stays native WordPress.
 */
final class Brand {

	/**
	 * Full product name. A brand name, so it is not translated.
	 */
	const NAME = 'Baltoro Secure My Site';

	/**
	 * Company name.
	 */
	const COMPANY = 'BaltoroTech';

	/**
	 * Protections the free plugin ships: the numbered list in HARDENING.md.
	 * A unit test keeps this, the readme and the plugin header in step.
	 */
	const PROTECTIONS = 82;

	/**
	 * Sidebar menu icon: the shield and padlock in one colour. WordPress
	 * recolours it to match the admin colour scheme. Source: the plugin icon
	 * in .wordpress-org/icon.svg, flattened to filled shapes.
	 */
	const MENU_ICON = 'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjQwIDMwIDE3NiAxOTYiPjxwYXRoIGZpbGw9ImJsYWNrIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiIGQ9Ik0xMjggMzYgTDIwMCA2NCBWMTI0IEMyMDAgMTcwIDE3MCAyMDQgMTI4IDIyMiBDODYgMjA0IDU2IDE3MCA1NiAxMjQgVjY0IFogTTEyOCA1OCBMNzQgNzggVjEyNCBDNzQgMTYwIDk2IDE4NyAxMjggMjAyIEMxNjAgMTg3IDE4MiAxNjAgMTgyIDEyNCBWNzggWiIvPjxwYXRoIGZpbGw9ImJsYWNrIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiIGQ9Ik0xMDYgMTE4IGg0NCBhOCA4IDAgMCAxIDggOCB2MzQgYTggOCAwIDAgMSAtOCA4IGgtNDQgYTggOCAwIDAgMSAtOCAtOCB2LTM0IGE4IDggMCAwIDEgOCAtOCBaIE0xMTQgMTQyIGwxMCAxMCBsMjAgLTIwIGwtNiAtNiBsLTE0IDE0IGwtNCAtNCBaIi8+PHBhdGggZmlsbD0iYmxhY2siIGQ9Ik0xMDUgMTE4IFYxMDQgYTIzIDIzIDAgMCAxIDQ2IDAgVjExOCBoLTEwIFYxMDQgYTEzIDEzIDAgMCAwIC0yNiAwIFYxMTggWiIvPjwvc3ZnPg==';

	/**
	 * Register hooks.
	 */
	public static function register(): void {
		add_action( 'in_admin_header', array( __CLASS__, 'masthead' ) );
	}

	/**
	 * The shield logo as inline SVG, for dark backgrounds (navy is see-through).
	 *
	 * @param int    $size  Height in pixels.
	 * @param string $extra Extra class.
	 */
	public static function logo( int $size = 32, string $extra = '' ): string {
		$width = (int) round( $size * 152 / 194 );
		return sprintf(
			'<svg class="swph-logo %1$s" width="%2$d" height="%3$d" viewBox="52 32 152 194" aria-hidden="true" focusable="false">'
			. '<path fill="#14B8A6" fill-rule="evenodd" d="M128 36 L200 64 V124 C200 170 170 204 128 222 C86 204 56 170 56 124 V64 Z M128 52 L70 74 V124 C70 162 94 191 128 207 C162 191 186 162 186 124 V74 Z"/>'
			. '<rect x="98" y="118" width="60" height="50" rx="8" fill="#14B8A6"/>'
			. '<path d="M110 118 V104 a18 18 0 0 1 36 0 V118" fill="none" stroke="#14B8A6" stroke-width="10"/>'
			. '<path d="M114 142 l10 10 l20 -20" fill="none" stroke="#0F2A44" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>'
			. '</svg>',
			esc_attr( $extra ),
			$width,
			$size
		);
	}

	/**
	 * Whether the current screen is one of the plugin's own.
	 */
	public static function is_ours(): bool {
		global $plugin_page;
		if ( ! is_string( $plugin_page ) || '' === $plugin_page ) {
			return false;
		}
		foreach ( self::screens() as $screen ) {
			if ( $screen['slug'] === $plugin_page ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The plugin's screens as WordPress registered them, in menu order, that
	 * this user may open. Pro adds its screens to the same menu, so they show up
	 * here too.
	 *
	 * @return array<int,array{slug:string,title:string}>
	 */
	public static function screens(): array {
		global $submenu;
		$out = array();
		if ( ! is_array( $submenu ) || empty( $submenu[ Page::SLUG ] ) ) {
			return $out;
		}
		foreach ( (array) $submenu[ Page::SLUG ] as $item ) {
			if ( ! isset( $item[0], $item[1], $item[2] ) || ! current_user_can( (string) $item[1] ) ) {
				continue;
			}
			$out[] = array(
				'slug'  => (string) $item[2],
				'title' => (string) $item[0],
			);
		}
		return $out;
	}

	/**
	 * Print the masthead at the top of our screens.
	 */
	public static function masthead(): void {
		global $plugin_page;
		if ( ! self::is_ours() ) {
			return;
		}
		$current = (string) $plugin_page;
		$allowed = array(
			'span' => array(
				'class'      => true,
				'aria-label' => true,
			),
		);

		echo '<div class="swph-masthead" data-testid="swph-masthead">';
		echo '<div class="swph-masthead__bar">';
		printf(
			'<a class="swph-masthead__brand" href="%1$s">%2$s<span class="swph-masthead__name">%3$s</span></a>',
			esc_url( Page::url( Page::SLUG ) ),
			self::logo( 30 ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Fixed markup, class escaped in logo().
			esc_html( self::NAME )
		);
		/* translators: %s: company name, BaltoroTech. */
		echo '<span class="swph-masthead__by">' . esc_html( sprintf( __( 'by %s', 'baltoro-secure-my-site' ), self::COMPANY ) ) . '</span>';
		/* translators: %d: number of protections in the free plugin. */
		echo '<span class="swph-masthead__count" data-testid="swph-protections">' . esc_html( sprintf( __( '%d protections, all free', 'baltoro-secure-my-site' ), self::PROTECTIONS ) ) . '</span>';
		/* translators: %s: plugin version number. */
		echo '<span class="swph-masthead__version">' . esc_html( sprintf( __( 'Version %s', 'baltoro-secure-my-site' ), SWPH_VERSION ) ) . '</span>';
		echo '</div>';

		$screens = self::screens();
		if ( count( $screens ) > 1 ) {
			echo '<nav class="swph-masthead__nav" aria-label="' . esc_attr( self::NAME ) . '"><ul>';
			foreach ( $screens as $screen ) {
				$is = $screen['slug'] === $current;
				printf(
					'<li><a href="%1$s"%2$s>%3$s</a></li>',
					esc_url( Page::url( $screen['slug'] ) ),
					$is ? ' aria-current="page"' : '',
					wp_kses( $screen['title'], $allowed )
				);
			}
			echo '</ul></nav>';
		}
		echo '</div>';
	}

	/**
	 * Menu label in the sidebar. Short, so it fits on one line.
	 */
	public static function menu_label(): string {
		return __( 'Baltoro Security', 'baltoro-secure-my-site' );
	}
}
