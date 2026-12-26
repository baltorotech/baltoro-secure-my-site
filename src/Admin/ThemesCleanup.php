<?php
/**
 * The "Delete unused themes" screen, opened from the dashboard.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Score\Files;

defined( 'ABSPATH' ) || exit;

/**
 * Lists the themes the site doesn't use and deletes the ticked ones. A deleted
 * theme can't be brought back from here, so only WordPress's own default themes
 * are ticked in advance.
 */
final class ThemesCleanup {

	const ACTION = 'swph_delete_themes';

	/**
	 * Register the form handler.
	 */
	public static function register(): void {
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle' ) );
	}

	/**
	 * Address of the screen.
	 */
	public static function url(): string {
		return add_query_arg( 'view', 'themes', Page::url( Page::SLUG ) );
	}

	/**
	 * Whether the current user can delete themes here. On a network a theme that
	 * looks unused can be in use on another site, so that stays by hand.
	 */
	public static function available(): bool {
		if ( is_multisite() || ! current_user_can( 'delete_themes' ) ) {
			return false;
		}
		require_once ABSPATH . 'wp-admin/includes/file.php';
		// Core's delete_theme() looks at wp-content, whatever the theme folder is.
		return 'direct' === get_filesystem_method( array(), get_theme_root() ) && 'direct' === get_filesystem_method( array(), WP_CONTENT_DIR );
	}

	/**
	 * Unused themes that are safe to delete from here: real folders in the
	 * themes folder. Deleting follows links, so a linked theme, or a linked
	 * themes folder, could wipe files another site shares.
	 *
	 * @param string[]    $themes Unused theme folders.
	 * @param string|null $root   Themes folder, for tests.
	 * @return string[]
	 */
	public static function deletable( array $themes, ?string $root = null ): array {
		$root = untrailingslashit( $root ?? get_theme_root() );
		if ( is_link( $root ) || false === realpath( $root ) ) {
			return array();
		}
		return array_values(
			array_filter(
				$themes,
				static function ( $theme ) use ( $root ) {
					return '' !== $theme && realpath( $root . '/' . $theme ) === realpath( $root ) . '/' . $theme;
				}
			)
		);
	}

	/**
	 * Which of these themes WordPress.org has a theme of the same name for,
	 * going by the update check WordPress already keeps.
	 *
	 * @param string[] $themes  Theme folders.
	 * @param mixed    $updates The update_themes transient.
	 * @return string[]
	 */
	public static function replaceable( array $themes, $updates ): array {
		if ( ! is_object( $updates ) ) {
			return array();
		}
		$known = array();
		foreach ( array_merge( (array) ( $updates->response ?? array() ), (array) ( $updates->no_update ?? array() ) ) as $slug => $data ) {
			// A theme can add its own update server, which is no proof of a public copy.
			$url = is_array( $data ) ? (string) ( $data['package'] ?? '' ) : '';
			if ( 0 === strpos( $url, 'https://downloads.wordpress.org/theme/' ) ) {
				$known[] = (string) $slug;
			}
		}
		return array_values( array_intersect( $themes, $known ) );
	}

	/**
	 * Split the ticked themes into ones to delete and ones to keep. Only unused
	 * themes may go, and a parent stays while a theme that needs it stays.
	 *
	 * @param string[]             $chosen  Ticked theme folders.
	 * @param string[]             $spare   Unused theme folders.
	 * @param array<string,string> $parents Every installed theme folder to its parent's folder, or '' if it has none.
	 * @return array{delete:string[],needed:string[]}
	 */
	public static function plan( array $chosen, array $spare, array $parents ): array {
		$delete = array_values( array_unique( array_intersect( $chosen, $spare ) ) );
		$kept   = array_diff_key( $parents, array_flip( $delete ) );
		$needed = array_values( array_intersect( $delete, $kept ) );
		return array(
			'delete' => array_values( array_diff( $delete, $needed ) ),
			'needed' => $needed,
		);
	}

	/**
	 * A theme's name for people.
	 *
	 * @param string $theme Theme folder.
	 */
	private static function name( string $theme ): string {
		$name = (string) wp_get_theme( $theme )->get( 'Name' );
		return '' === $name ? $theme : $name;
	}

	/**
	 * Render the screen.
	 */
	public static function render(): void {
		echo '<h1>' . esc_html__( 'Delete unused themes', 'baltoro-secure-my-site' ) . '</h1>';
		Page::render_flash();
		$back   = sprintf( '<a class="button" href="%s">%s</a>', esc_url( Page::url( Page::SLUG ) ), esc_html__( 'Back to the dashboard', 'baltoro-secure-my-site' ) );
		$themes = self::deletable( Files::unused_themes() );
		if ( array() === $themes || ! self::available() ) {
			echo '<p>' . ( array() === $themes ? esc_html__( 'There are no unused themes.', 'baltoro-secure-my-site' ) : esc_html__( 'Themes can\'t be deleted from here on this site.', 'baltoro-secure-my-site' ) ) . '</p><p>' . $back . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $back is escaped above.
			return;
		}
		$safe = self::replaceable( $themes, get_site_transient( 'update_themes' ) );
		echo '<p class="swph-lede">' . esc_html__( 'Your site doesn\'t use these themes, but their files can still be attacked. The theme you use now, and one default theme to fall back on, are not in this list and stay.', 'baltoro-secure-my-site' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-testid="swph-themes-form">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION ) . '" />';
		wp_nonce_field( self::ACTION );
		echo '<fieldset class="swph-setup"><legend>' . esc_html__( 'Themes to delete', 'baltoro-secure-my-site' ) . '</legend>';
		foreach ( $themes as $theme ) {
			$known = in_array( $theme, $safe, true );
			printf(
				'<label><input type="checkbox" name="themes[]" value="%1$s" %2$s data-testid="swph-theme" /> %3$s <span class="description">%4$s</span></label>',
				esc_attr( $theme ),
				checked( $known && Files::default_year( $theme ) > 0, true, false ),
				esc_html( self::name( $theme ) ),
				$known
					? esc_html__( 'A theme with this name is on WordPress.org, so you can install that one again.', 'baltoro-secure-my-site' )
					: esc_html__( 'Not found on WordPress.org, so this may be your only copy. Tick it only if you are sure.', 'baltoro-secure-my-site' )
			);
		}
		echo '</fieldset>';
		echo '<p class="description">' . esc_html__( 'Deleting can\'t be undone. If someone edited a theme\'s own files, those edits are lost too.', 'baltoro-secure-my-site' ) . '</p>';
		echo '<p><button type="submit" class="button button-primary" data-testid="swph-themes-delete">' . esc_html__( 'Delete the ticked themes', 'baltoro-secure-my-site' ) . '</button> ' . $back . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $back is escaped above.
		echo '</form>';
	}

	/**
	 * Delete the ticked themes.
	 */
	public static function handle(): void {
		Page::guard();
		check_admin_referer( self::ACTION );
		if ( ! self::available() ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
		$chosen  = isset( $_POST['themes'] ) ? array_map( 'sanitize_text_field', array_filter( (array) wp_unslash( $_POST['themes'] ), 'is_string' ) ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized by array_map(), and only names of installed themes are used.
		$parents = array();
		foreach ( wp_get_themes( array( 'errors' => null ) ) as $folder => $theme ) {
			$parents[ (string) $folder ] = $theme->get_template() === (string) $folder ? '' : (string) $theme->get_template();
		}
		$plan = self::plan( $chosen, self::deletable( Files::unused_themes() ), $parents );
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/theme.php';
		$gone   = array();
		$errors = array();
		foreach ( $plan['delete'] as $theme ) {
			$name = self::name( $theme );
			if ( true === delete_theme( $theme ) ) {
				$gone[] = $name;
			} else {
				/* translators: %s: theme name. */
				$errors[] = sprintf( __( '%s could not be deleted. Try it under Appearance > Themes.', 'baltoro-secure-my-site' ), $name );
			}
		}
		foreach ( $plan['needed'] as $theme ) {
			/* translators: %s: theme name. */
			$errors[] = sprintf( __( '%s was kept, because another installed theme needs it.', 'baltoro-secure-my-site' ), self::name( $theme ) );
		}
		$flash = array();
		if ( array() !== $gone ) {
			/* translators: %s: theme names. */
			$flash['success'] = sprintf( __( 'Deleted: %s', 'baltoro-secure-my-site' ), implode( ', ', $gone ) );
		}
		if ( array() !== $errors ) {
			$flash['error'] = implode( ' ', $errors );
		}
		if ( array() === $flash ) {
			$flash['error'] = __( 'No theme was ticked, so nothing was deleted.', 'baltoro-secure-my-site' );
		}
		Page::flash( $flash );
		wp_safe_redirect( array() === $gone ? self::url() : Page::url( Page::SLUG ) );
		exit;
	}
}
