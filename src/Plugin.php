<?php
/**
 * Main plugin class: boots modules.
 *
 * @package SWPH
 */

namespace SWPH;

defined( 'ABSPATH' ) || exit;

/**
 * Boots the plugin once and holds the list of modules.
 */
final class Plugin {

	/**
	 * Whether boot() has run.
	 *
	 * @var bool
	 */
	private static $booted = false;

	/**
	 * Module class names. Each implements Module.
	 *
	 * @var string[]
	 */
	private static $modules = array(
		Alerts\Events::class,
		Alerts\Email::class,
		Admin\Page::class,
		Admin\Widget::class,
		Admin\ProPromo::class,
		Admin\WhatsNew::class,
		Admin\UpdateCheck::class,
		Admin\ReviewPrompt::class,
		Admin\HelpPage::class,
		Admin\NotificationsPage::class,
		Push\Push::class,
		Admin\FirewallPage::class,
		Firewall\Firewall::class,
		Firewall\SelfCheck::class,
		Admin\MalwarePage::class,
		Malware\Scan::class,
		Admin\VulnsPage::class,
		Vulns\Monitor::class,
		Firewall\Extended::class,
		Rules\Updates::class,
		Connect\Connect::class,
		Login\Protection::class,
		Login\Captcha::class,
		Login\LeakedPasswords::class,
		TwoFactor\Manager::class,
		Gate\Gate::class,
		Hardening\Exposure::class,
		Hardening\Config::class,
		Hardening\Headers::class,
		Hardening\Accounts::class,
		Hardening\LoginUrl::class,
		Scan\CoreFiles::class,
		Log\Upkeep::class,
		Log\Recorder::class,
		Log\SiteWatch::class,
		Log\ContentWatch::class,
		Admin\ActivityPage::class,
		Badge::class,
	);

	/**
	 * Boot the plugin. Runs on plugins_loaded.
	 */
	public static function boot(): void {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;

		/**
		 * Filters the list of module classes to load.
		 *
		 * @param string[] $modules Fully qualified class names implementing \SWPH\Module.
		 */
		$modules = apply_filters( 'swph_modules', self::$modules );
		$modules = Log\LegacyPro::take_over( (array) $modules );

		foreach ( $modules as $class_name ) {
			if ( is_string( $class_name ) && class_exists( $class_name ) && is_subclass_of( $class_name, Module::class ) ) {
				( new $class_name() )->register();
			}
		}

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			Host\Command::register();
		}

		do_action( 'swph_loaded' );
	}

	/**
	 * Whether the emergency recovery constant is set, which pauses lockouts, 2FA and approvals.
	 */
	public static function in_recovery_mode(): bool {
		return defined( 'SWPH_RECOVERY_MODE' ) && true === SWPH_RECOVERY_MODE;
	}
}
