<?php
/**
 * Unit test bootstrap. Uses Brain Monkey to stub WordPress functions.
 */

require dirname( __DIR__ ) . '/vendor/autoload.php';

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', sys_get_temp_dir() . '/wordpress/' );
}
if ( ! defined( 'SWPH_VERSION' ) ) {
	define( 'SWPH_VERSION', '0.0.0-test' );
	define( 'SWPH_FILE', dirname( __DIR__ ) . '/baltoro-secure-my-site.php' );
	define( 'SWPH_DIR', dirname( __DIR__ ) . '/' );
}

require dirname( __DIR__ ) . '/src/Autoloader.php';
\SWPH\Autoloader::register();

if ( ! class_exists( 'WP_Error' ) ) {
	// Minimal stand-in for unit tests.
	class WP_Error {
		private $errors = array();
		public function __construct( $code = '', $message = '' ) {
			if ( $code ) {
				$this->errors[ $code ] = array( $message );
			}
		}
		public function get_error_code() {
			$codes = array_keys( $this->errors );
			return $codes ? $codes[0] : '';
		}
		public function get_error_codes() {
			return array_keys( $this->errors );
		}
		public function add( $code, $message ) {
			$this->errors[ $code ][] = $message;
		}
		public function get_error_message() {
			$code = $this->get_error_code();
			return $code ? $this->errors[ $code ][0] : '';
		}
	}
}
if ( ! function_exists( 'is_wp_error' ) ) {
	function is_wp_error( $thing ) {
		return $thing instanceof WP_Error;
	}
}
