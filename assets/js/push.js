/* Baltoro Secure My Site: turn on browser alerts on the alerts page. */
( function () {
	'use strict';

	var button = document.getElementById( 'swph-push-on' );
	var status = document.getElementById( 'swph-push-status' );
	var config = window.swphPush;
	if ( ! button || ! status || ! config ) {
		return;
	}

	function say( text ) {
		status.textContent = text;
	}

	function keyBytes( text ) {
		var base64 = ( text + '='.repeat( ( 4 - ( text.length % 4 ) ) % 4 ) ).replace( /-/g, '+' ).replace( /_/g, '/' );
		var raw = window.atob( base64 );
		var out = new Uint8Array( raw.length );
		for ( var i = 0; i < raw.length; i++ ) {
			out[ i ] = raw.charCodeAt( i );
		}
		return out;
	}

	function sameKey( buffer, key ) {
		if ( ! buffer ) {
			return false;
		}
		var bytes = new Uint8Array( buffer );
		if ( bytes.length !== key.length ) {
			return false;
		}
		for ( var i = 0; i < key.length; i++ ) {
			if ( bytes[ i ] !== key[ i ] ) {
				return false;
			}
		}
		return true;
	}

	function activeWorker( registration ) {
		if ( registration.active ) {
			return Promise.resolve( registration );
		}
		return new Promise( function ( resolve ) {
			var worker = registration.installing || registration.waiting;
			worker.addEventListener( 'statechange', function () {
				if ( 'activated' === worker.state ) {
					resolve( registration );
				}
			} );
		} );
	}

	if ( ! window.isSecureContext || ! ( 'serviceWorker' in navigator ) || ! ( 'PushManager' in window ) || ! ( 'Notification' in window ) || ! config.key ) {
		button.disabled = true;
		say( config.nosupport );
		return;
	}

	button.addEventListener( 'click', function () {
		button.disabled = true;
		say( config.working );
		Notification.requestPermission()
			.then( function ( permission ) {
				if ( 'granted' !== permission ) {
					throw new Error( 'denied' );
				}
				return navigator.serviceWorker.register( config.worker, { scope: config.scope } );
			} )
			.then( activeWorker )
			.then( function ( registration ) {
				var key = keyBytes( config.key );
				var subscribe = function () {
					return registration.pushManager.subscribe( { userVisibleOnly: true, applicationServerKey: key } );
				};
				return registration.pushManager.getSubscription().then( function ( existing ) {
					if ( ! existing ) {
						return subscribe();
					}
					// A subscription made with an older site key can't receive alerts.
					if ( sameKey( existing.options.applicationServerKey, key ) ) {
						return existing;
					}
					return existing.unsubscribe().then( subscribe );
				} );
			} )
			.then( function ( subscription ) {
				var data = subscription.toJSON();
				return fetch( config.rest, {
					method: 'POST',
					credentials: 'same-origin',
					headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': config.nonce },
					body: JSON.stringify( { endpoint: data.endpoint, p256dh: data.keys.p256dh, auth: data.keys.auth } )
				} );
			} )
			.then( function ( response ) {
				if ( ! response.ok ) {
					throw new Error( 'rejected' );
				}
				window.location.reload();
			} )
			.catch( function ( error ) {
				button.disabled = false;
				say( error && 'denied' === error.message ? config.denied : config.failed );
			} );
	} );
}() );
