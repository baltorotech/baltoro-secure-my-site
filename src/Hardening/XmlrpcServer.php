<?php
/**
 * XML-RPC server without the system methods attackers use.
 *
 * @package SWPH
 */

namespace SWPH\Hardening;

defined( 'ABSPATH' ) || exit;

/**
 * WordPress adds system.multicall and system.listMethods after the
 * xmlrpc_methods filter has run, so they can only be taken out here. This file
 * is loaded only by the wp_xmlrpc_server_class filter, once core has loaded the
 * parent class.
 */
class XmlrpcServer extends \wp_xmlrpc_server {

	/**
	 * Add the system methods, then drop the risky ones.
	 */
	public function setCallbacks() { // phpcs:ignore WordPress.NamingConventions.ValidFunctionName.MethodNameInvalid -- Overrides IXR_Server::setCallbacks().
		parent::setCallbacks();
		foreach ( Exposure::RISKY_XMLRPC as $method ) {
			unset( $this->callbacks[ $method ] );
		}
	}
}
