/**
 * WordPress moves the comment form under a comment when someone presses Reply.
 * Moving it reloads Cloudflare's frame, so start the check again there.
 */
document.addEventListener( 'click', function ( event ) {
	if ( ! event.target.closest || ! event.target.closest( '.comment-reply-link, #cancel-comment-reply-link' ) ) {
		return;
	}
	window.setTimeout( function () {
		var widget = document.querySelector( '#commentform .cf-turnstile, .comment-form .cf-turnstile' );
		if ( widget && window.turnstile ) {
			window.turnstile.reset( widget );
		}
	}, 0 );
} );
