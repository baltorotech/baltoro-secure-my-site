<?php
/**
 * Notes for sites that run another security plugin doing the same job.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Wordfence is the plugin people most often run next to this one. Two
 * firewalls or two malware scans on one site add server load without adding
 * much protection, so the Firewall and Malware scan screens say so. Nothing
 * is ever switched off here: the person picks. Both also have two-factor login,
 * so the profile says which section is which.
 */
final class Overlap {

	/**
	 * Where the switching steps are.
	 */
	const FAQ = 'https://wordpress.org/plugins/baltoro-secure-my-site/#faq';

	/**
	 * Whether Wordfence is active on this site.
	 */
	public static function wordfence(): bool {
		return defined( 'WORDFENCE_VERSION' );
	}

	/**
	 * Whether Wordfence's login security is active, either as part of Wordfence
	 * or as its separate Login Security plugin.
	 */
	public static function wordfence_login(): bool {
		return self::wordfence() || defined( 'WORDFENCE_LS_VERSION' );
	}

	/**
	 * A line on the profile, where both plugins have a two-factor section. Only
	 * for people who manage this plugin, so other accounts don't learn what runs here.
	 */
	public static function login_note(): void {
		if ( ! self::wordfence_login() || ! current_user_can( Page::capability() ) ) {
			return;
		}
		echo '<p class="description" data-testid="swph-overlap-login">' . esc_html__( 'Wordfence has its own two-factor login, shown separately on this page and in the Users list. Its status doesn\'t include the settings below. You only need one of the two.', 'baltoro-secure-my-site' ) . '</p>';
	}

	/**
	 * The note for one screen: firewall or malware.
	 *
	 * @param string $what firewall or malware.
	 */
	public static function render( string $what ): void {
		if ( ! self::wordfence() ) {
			return;
		}
		if ( 'firewall' === $what ) {
			$text = __( 'Wordfence is also running a firewall on this site. Two firewalls check every request twice, which adds load without adding much protection, so most sites keep one. To keep this one, let it block attacks (or watch only for a few days first, and check the log below), then turn off Wordfence\'s firewall.', 'baltoro-secure-my-site' );
		} else {
			$text = __( 'Wordfence also scans this site for malware. Each scan takes server time, so this plugin\'s scheduled scan runs at a different time of day from Wordfence\'s. If your host is slow or limits resources, keep the schedule on in only one of them.', 'baltoro-secure-my-site' );
		}
		echo '<div class="notice notice-info inline swph-overlap" data-testid="swph-overlap-' . esc_attr( $what ) . '"><p>' . esc_html( $text ) . ' <a href="' . esc_url( self::FAQ ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'How to switch from Wordfence', 'baltoro-secure-my-site' ) . '</a></p></div>';
	}
}
