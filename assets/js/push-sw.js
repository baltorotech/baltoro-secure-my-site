/* Baltoro Secure My Site: service worker for browser security alerts. */
/* Served as a fixed file. It opens only pages from the list below, inside this site's admin (the worker's scope). */
'use strict';

var SWPH_PAGES = {
	d: 'admin.php?page=swph',
	m: 'admin.php?page=swph-malware',
	a: 'admin.php?page=swph-approvals',
	f: 'admin.php?page=swph-firewall',
	h: 'admin.php?page=swph-hardening',
	n: 'admin.php?page=swph-notifications',
	v: 'admin.php?page=swph-vulns',
	p: 'plugins.php',
	D: 'network/admin.php?page=swph',
	M: 'network/admin.php?page=swph-malware',
	A: 'network/admin.php?page=swph-approvals',
	F: 'network/admin.php?page=swph-firewall',
	H: 'network/admin.php?page=swph-hardening',
	N: 'network/admin.php?page=swph-notifications',
	V: 'network/admin.php?page=swph-vulns',
	P: 'network/plugins.php'
};

function swphText( value, max ) {
	return typeof value === 'string' ? value.slice( 0, max ) : '';
}

function swphPage( code ) {
	var path = Object.prototype.hasOwnProperty.call( SWPH_PAGES, code ) ? SWPH_PAGES[ code ] : SWPH_PAGES.d;
	var url = new URL( path, self.registration.scope );
	if ( url.origin !== self.location.origin || url.href.indexOf( self.registration.scope ) !== 0 ) {
		return null;
	}
	return url.href;
}

self.addEventListener( 'push', function ( event ) {
	var data = {};
	try {
		data = event.data ? event.data.json() : {};
	} catch ( e ) {
		data = {};
	}
	var title = swphText( data.t, 120 ) || 'Security alert';
	event.waitUntil(
		self.registration.showNotification( title, {
			body: swphText( data.b, 300 ),
			tag: 'swph-' + swphText( data.c, 2 ),
			data: { c: swphText( data.c, 2 ) }
		} )
	);
} );

self.addEventListener( 'notificationclick', function ( event ) {
	event.notification.close();
	var url = swphPage( event.notification.data && event.notification.data.c );
	if ( ! url ) {
		return;
	}
	event.waitUntil(
		self.clients.matchAll( { type: 'window', includeUncontrolled: true } ).then( function ( list ) {
			for ( var i = 0; i < list.length; i++ ) {
				if ( list[ i ].url === url && 'focus' in list[ i ] ) {
					return list[ i ].focus();
				}
			}
			return self.clients.openWindow( url );
		} )
	);
} );
