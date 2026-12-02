<?php
/**
 * Interface every feature module implements.
 *
 * @package SWPH
 */

namespace SWPH;

defined( 'ABSPATH' ) || exit;

/**
 * A feature module registers its own hooks.
 */
interface Module {

	/**
	 * Register hooks. Called once on plugins_loaded.
	 */
	public function register(): void;
}
