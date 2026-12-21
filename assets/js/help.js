/**
 * Get help page: keeps the report preview in step with the form, and copies it.
 * The page works without this script; it only adds the live preview and Copy.
 */
( function () {
	'use strict';

	var form = document.getElementById( 'swph-help-form' );
	var report = document.getElementById( 'swph-help-report' );
	if ( ! form || ! report ) {
		return;
	}

	var l10n = window.swphHelp || {};
	var message = document.getElementById( 'swph-help-message' );
	var name = document.getElementById( 'swph-help-name' );
	var email = document.getElementById( 'swph-help-email' );
	var copy = document.getElementById( 'swph-help-copy' );
	var forum = document.getElementById( 'swph-help-forum' );
	var status = document.getElementById( 'swph-help-status' );
	var note = report.querySelector( '[data-part="message"]' );

	function messageText() {
		var lines = [ l10n.messageHead || '## Message' ];
		lines.push( ( l10n.nameLabel || 'Name' ) + ': ' + name.value.trim() );
		lines.push( ( l10n.emailLabel || 'Reply to' ) + ': ' + email.value.trim() );
		lines.push( '' );
		lines.push( message.value.trim() || l10n.emptyNote || '' );
		return lines.join( '\n' );
	}

	function update() {
		note.textContent = messageText();
		note.classList.toggle( 'is-empty', ! message.value.trim() );
		form.querySelectorAll( 'input[data-section]' ).forEach( function ( box ) {
			var block = report.querySelector( '[data-part="' + box.getAttribute( 'data-section' ) + '"]' );
			if ( block ) {
				block.hidden = ! box.checked;
			}
		} );
	}

	// What Copy gives: the shown report, but never the name or reply email,
	// because it is meant to be pasted into a public forum topic.
	function reportText() {
		var parts = [ [ l10n.messageHead || '## Message', '', message.value.trim() ].join( '\n' ) ];
		report.querySelectorAll( '.swph-report__block' ).forEach( function ( block ) {
			if ( block !== note && ! block.hidden ) {
				parts.push( block.textContent );
			}
		} );
		return parts.join( '\n\n' );
	}

	function say( text ) {
		status.textContent = '';
		window.setTimeout( function () {
			status.textContent = text;
		}, 50 );
	}

	// Where the browser refuses the clipboard, show the text to copy by hand.
	function selectReport( text ) {
		var box = document.getElementById( 'swph-help-copytext' );
		if ( ! box ) {
			box = document.createElement( 'textarea' );
			box.id = 'swph-help-copytext';
			box.className = 'large-text code';
			box.rows = 8;
			box.readOnly = true;
			box.setAttribute( 'aria-label', l10n.copyBox || 'Report to copy' );
			box.setAttribute( 'data-testid', 'swph-help-copytext' );
			status.parentNode.insertBefore( box, status.nextSibling );
		}
		box.value = text;
		box.focus();
		box.select();
	}

	form.addEventListener( 'input', update );
	form.addEventListener( 'change', update );
	form.addEventListener( 'submit', function () {
		var send = form.querySelector( 'button[type="submit"]' );
		window.setTimeout( function () {
			send.disabled = true;
			send.textContent = l10n.sending || send.textContent;
		}, 0 );
	} );

	copy.hidden = false;
	function copyReport() {
		var text = reportText();
		var done = false;
		function fallback() {
			if ( ! done ) {
				done = true;
				selectReport( text );
				say( l10n.copyFailed );
			}
		}
		if ( ! navigator.clipboard || ! window.isSecureContext ) {
			fallback();
			return;
		}
		// Some browsers never settle the promise when permission is withheld.
		window.setTimeout( fallback, 2000 );
		navigator.clipboard.writeText( text ).then( function () {
			if ( ! done ) {
				done = true;
				say( l10n.copied );
			}
		}, fallback );
	}
	copy.addEventListener( 'click', copyReport );
	// The forum link opens normally; the report is copied on the way out.
	if ( forum ) {
		forum.addEventListener( 'click', copyReport );
	}

	update();
}() );
