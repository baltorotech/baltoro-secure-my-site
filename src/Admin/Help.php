<?php
/**
 * Links from the plugin's screens to its help pages on baltorotech.com.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Each topic has one page; a setting on it has its own #anchor. The links are
 * tagged so we can see which screens send people to which page. Nothing is sent
 * from the site: the tag only travels if the admin clicks the link.
 */
final class Help {

	/**
	 * Where the free plugin's help pages live.
	 */
	const BASE = 'https://baltorotech.com/plugins/baltoro-secure-my-site/features/';

	/**
	 * Topic pages, grouped by the area they sit under on the site.
	 */
	const AREAS = array(
		'wordpress-login-security'    => array( 'limit-login-attempts', 'cloudflare-real-visitor-ip', 'block-admin-username', 'custom-login-url', 'login-captcha' ),
		'wordpress-account-security'  => array( 'two-factor-authentication', 'application-passwords', 'force-https-admin' ),
		'wordpress-admin-takeover'    => array( 'new-admin-approval', 'lock-registration-settings' ),
		'wordpress-hardening'         => array( 'disable-xml-rpc', 'hide-wordpress-usernames', 'disable-file-editor', 'hide-php-errors', 'disable-pingbacks', 'firewall' ),
		'wordpress-server-security'   => array( 'security-headers', 'htaccess-security-rules' ),
		'wordpress-hack-detection'    => array( 'security-score', 'find-hidden-admin-accounts', 'wordpress-core-file-check', 'must-use-plugins-monitor', 'file-permissions-check', 'malware-scan', 'vulnerable-plugin-alerts' ),
		'wordpress-security-recovery' => array( 'recovery-mode', 'undo-and-rollback', 'get-help', 'plugin-auto-updates' ),
	);

	/**
	 * Area a topic page sits under, or '' for an unknown topic.
	 *
	 * @param string $topic Topic slug.
	 */
	public static function area( string $topic ): string {
		foreach ( self::AREAS as $area => $topics ) {
			if ( in_array( $topic, $topics, true ) ) {
				return $area;
			}
		}
		return '';
	}

	/**
	 * Address of a help page. An unknown topic links to the guides' home page.
	 *
	 * @param string $topic  Topic slug, such as 'limit-login-attempts'.
	 * @param string $anchor Setting on the page, without '#'. Optional.
	 * @param string $where  Screen the link is on, such as 'hardening'.
	 */
	public static function url( string $topic, string $anchor = '', string $where = '' ): string {
		$topic = sanitize_title( $topic );
		$area  = self::area( $topic );
		$url   = add_query_arg(
			array(
				'utm_source'   => 'plugin',
				'utm_medium'   => 'free',
				'utm_campaign' => 'help',
				'utm_content'  => sanitize_key( trim( $where . '-' . ( '' === $anchor ? $topic : $anchor ), '-' ) ),
			),
			'' === $area ? self::BASE : self::BASE . $area . '/' . $topic . '/'
		);
		return '' === $anchor ? $url : $url . '#' . sanitize_title( $anchor );
	}

	/**
	 * A small "?" link, for next to a setting or a heading.
	 *
	 * @param string $topic  Topic slug.
	 * @param string $about  What the page explains, read by screen readers and shown on hover.
	 * @param string $anchor Setting on the page. Optional.
	 * @param string $where  Screen the link is on.
	 */
	public static function icon( string $topic, string $about, string $anchor = '', string $where = '' ): string {
		/* translators: %s: name of a feature or setting. */
		$label = sprintf( __( 'Help: %s (opens baltorotech.com in a new tab)', 'baltoro-secure-my-site' ), $about );
		return sprintf(
			'<a class="swph-help-link" href="%1$s" target="_blank" rel="noopener" title="%2$s"><span class="dashicons dashicons-editor-help" aria-hidden="true"></span><span class="screen-reader-text">%2$s</span></a>',
			esc_url( self::url( $topic, $anchor, $where ) ),
			esc_attr( $label )
		);
	}

	/**
	 * A heading with its help icon beside it, not inside it, so the heading's
	 * own text stays clean for screen readers and tests. A section heading and
	 * its icon share a wrapper that carries the id.
	 *
	 * A page title uses core's wp-heading-inline pattern, with the
	 * wp-header-end marker after it so admin notices still land below.
	 *
	 * @param string $tag    'h1' or 'h2'.
	 * @param string $text   Heading text.
	 * @param string $topic  Topic slug.
	 * @param string $anchor Setting on the page. Optional.
	 * @param string $where  Screen the link is on.
	 * @param string $id     Heading id. Optional.
	 */
	public static function heading( string $tag, string $text, string $topic, string $anchor = '', string $where = '', string $id = '' ): string {
		$icon = self::icon( $topic, $text, $anchor, $where );
		if ( 'h1' === $tag ) {
			return '<h1 class="wp-heading-inline">' . esc_html( $text ) . '</h1> ' . $icon . '<hr class="wp-header-end" />';
		}
		// The id goes on the wrapper, so "#id + p" still finds the section's first paragraph.
		return sprintf(
			'<div class="swph-help-heading"%1$s><h2>%2$s</h2> %3$s</div>',
			'' === $id ? '' : ' id="' . esc_attr( $id ) . '"',
			esc_html( $text ),
			$icon
		);
	}

	/**
	 * A "Learn more" text link, for the end of a description.
	 *
	 * @param string $topic  Topic slug.
	 * @param string $about  What the page explains, read by screen readers.
	 * @param string $anchor Setting on the page. Optional.
	 * @param string $where  Screen the link is on.
	 */
	public static function more( string $topic, string $about, string $anchor = '', string $where = '' ): string {
		return sprintf(
			'<a class="swph-help-more" href="%1$s" target="_blank" rel="noopener">%2$s<span class="screen-reader-text">: %3$s %4$s</span></a>',
			esc_url( self::url( $topic, $anchor, $where ) ),
			esc_html__( 'Learn more', 'baltoro-secure-my-site' ),
			esc_html( $about ),
			esc_html__( '(opens baltorotech.com in a new tab)', 'baltoro-secure-my-site' )
		);
	}
}
