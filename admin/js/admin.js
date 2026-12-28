/**
 * BLT Secure admin — Cloudflare tab AJAX.
 *
 * @package Blt_Secure
 */

( function () {
	'use strict';

	if ( typeof window.bltSecure === 'undefined' ) {
		return;
	}

	var cfg = window.bltSecure;

	function post( action, data ) {
		var body = new URLSearchParams();
		body.set( 'action', action );
		body.set( '_ajax_nonce', cfg.nonce );
		Object.keys( data || {} ).forEach( function ( key ) {
			body.set( key, data[ key ] );
		} );

		return fetch( cfg.ajaxUrl, {
			method: 'POST',
			credentials: 'same-origin',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: body.toString()
		} ).then( function ( response ) {
			return response.json();
		} );
	}

	function setMessage( el, text, isError ) {
		if ( el ) {
			el.textContent = text || '';
			el.style.color = isError ? '#b32d2e' : '';
		}
	}

	// Token connect.
	var connectBtn = document.getElementById( 'blt-cf-connect' );
	if ( connectBtn ) {
		connectBtn.addEventListener( 'click', function () {
			var tokenInput = document.getElementById( 'blt-cf-token' );
			var status = document.getElementById( 'blt-cf-status' );

			connectBtn.disabled = true;
			setMessage( status, cfg.i18n.working, false );

			post( 'blt_secure_cf_save_token', { token: tokenInput.value } ).then( function ( json ) {
				if ( json.success ) {
					setMessage( status, json.data.message, false );
					window.location.reload();
				} else {
					connectBtn.disabled = false;
					setMessage( status, json.data.message, true );
				}
			} ).catch( function () {
				connectBtn.disabled = false;
				setMessage( status, cfg.i18n.error, true );
			} );
		} );
	}

	// Token disconnect.
	var disconnectBtn = document.getElementById( 'blt-cf-disconnect' );
	if ( disconnectBtn ) {
		disconnectBtn.addEventListener( 'click', function () {
			disconnectBtn.disabled = true;
			post( 'blt_secure_cf_delete_token', {} ).then( function () {
				window.location.reload();
			} );
		} );
	}

	// GitHub updates token (Advanced tab) — same flow as the CF token.
	var ghConnectBtn = document.getElementById( 'blt-gh-connect' );
	if ( ghConnectBtn ) {
		ghConnectBtn.addEventListener( 'click', function () {
			var tokenInput = document.getElementById( 'blt-gh-token' );
			var status = document.getElementById( 'blt-gh-status' );

			ghConnectBtn.disabled = true;
			setMessage( status, cfg.i18n.working, false );

			post( 'blt_secure_gh_save_token', { token: tokenInput.value } ).then( function ( json ) {
				if ( json.success ) {
					setMessage( status, json.data.message, false );
					window.location.reload();
				} else {
					ghConnectBtn.disabled = false;
					setMessage( status, json.data.message, true );
				}
			} ).catch( function () {
				ghConnectBtn.disabled = false;
				setMessage( status, cfg.i18n.error, true );
			} );
		} );
	}

	var ghDisconnectBtn = document.getElementById( 'blt-gh-disconnect' );
	if ( ghDisconnectBtn ) {
		ghDisconnectBtn.addEventListener( 'click', function () {
			ghDisconnectBtn.disabled = true;
			post( 'blt_secure_gh_delete_token', {} ).then( function () {
				window.location.reload();
			} );
		} );
	}

	// Slack webhook (Advanced tab) — same flow as the GitHub token.
	var slackConnectBtn = document.getElementById( 'blt-slack-connect' );
	if ( slackConnectBtn ) {
		slackConnectBtn.addEventListener( 'click', function () {
			var input = document.getElementById( 'blt-slack-webhook' );
			var status = document.getElementById( 'blt-slack-status' );

			slackConnectBtn.disabled = true;
			setMessage( status, cfg.i18n.working, false );

			post( 'blt_secure_slack_save', { webhook: input.value } ).then( function ( json ) {
				if ( json.success ) {
					setMessage( status, json.data.message, false );
					window.location.reload();
				} else {
					slackConnectBtn.disabled = false;
					setMessage( status, json.data.message, true );
				}
			} ).catch( function () {
				slackConnectBtn.disabled = false;
				setMessage( status, cfg.i18n.error, true );
			} );
		} );
	}

	var slackDisconnectBtn = document.getElementById( 'blt-slack-disconnect' );
	if ( slackDisconnectBtn ) {
		slackDisconnectBtn.addEventListener( 'click', function () {
			slackDisconnectBtn.disabled = true;
			post( 'blt_secure_slack_delete', {} ).then( function () {
				window.location.reload();
			} );
		} );
	}

	// Fleet enrollment token (Advanced tab).
	var fleetConnectBtn = document.getElementById( 'blt-fleet-connect' );
	if ( fleetConnectBtn ) {
		fleetConnectBtn.addEventListener( 'click', function () {
			var input = document.getElementById( 'blt-fleet-token' );
			var status = document.getElementById( 'blt-fleet-status' );

			fleetConnectBtn.disabled = true;
			setMessage( status, cfg.i18n.working, false );

			post( 'blt_secure_fleet_save', { token: input.value } ).then( function ( json ) {
				if ( json.success ) {
					window.location.reload();
				} else {
					fleetConnectBtn.disabled = false;
					setMessage( status, json.data.message, true );
				}
			} ).catch( function () {
				fleetConnectBtn.disabled = false;
				setMessage( status, cfg.i18n.error, true );
			} );
		} );
	}

	var fleetDisconnectBtn = document.getElementById( 'blt-fleet-disconnect' );
	if ( fleetDisconnectBtn ) {
		fleetDisconnectBtn.addEventListener( 'click', function () {
			fleetDisconnectBtn.disabled = true;
			post( 'blt_secure_fleet_delete', {} ).then( function () {
				window.location.reload();
			} );
		} );
	}

	var fleetReportBtn = document.getElementById( 'blt-fleet-report' );
	if ( fleetReportBtn ) {
		fleetReportBtn.addEventListener( 'click', function () {
			var msg = document.getElementById( 'blt-fleet-msg' );
			fleetReportBtn.disabled = true;
			setMessage( msg, cfg.i18n.reporting, false );

			post( 'blt_secure_fleet_report', {} ).then( function ( json ) {
				fleetReportBtn.disabled = false;
				setMessage( msg, ( json.data && json.data.message ) || '', ! json.success );
			} ).catch( function () {
				fleetReportBtn.disabled = false;
				setMessage( msg, cfg.i18n.error, true );
			} );
		} );
	}

	// Health check: run a scan, then reload to render the fresh results.
	var hcRunBtn = document.getElementById( 'blt-hc-run' );
	if ( hcRunBtn ) {
		hcRunBtn.addEventListener( 'click', function () {
			var status = document.getElementById( 'blt-hc-status' );
			hcRunBtn.disabled = true;
			setMessage( status, cfg.i18n.scanning, false );

			post( 'blt_secure_health_run', {} ).then( function ( json ) {
				if ( json.success ) {
					window.location.reload();
				} else {
					hcRunBtn.disabled = false;
					setMessage( status, ( json.data && json.data.message ) || cfg.i18n.scanError, true );
				}
			} ).catch( function () {
				hcRunBtn.disabled = false;
				setMessage( status, cfg.i18n.scanError, true );
			} );
		} );
	}

	// Core scanner: run a scan, then reload to render the flagged files.
	var scanRunBtn = document.getElementById( 'blt-scan-run' );
	if ( scanRunBtn ) {
		scanRunBtn.addEventListener( 'click', function () {
			var status = document.getElementById( 'blt-scan-status' );
			scanRunBtn.disabled = true;
			setMessage( status, cfg.i18n.coreScan, false );

			post( 'blt_secure_core_scan_run', {} ).then( function ( json ) {
				if ( json.success ) {
					window.location.reload();
				} else {
					scanRunBtn.disabled = false;
					setMessage( status, ( json.data && json.data.message ) || cfg.i18n.scanError, true );
				}
			} ).catch( function () {
				scanRunBtn.disabled = false;
				setMessage( status, cfg.i18n.scanError, true );
			} );
		} );
	}

	// Malware scanner: run a scan, then reload to render the findings.
	var mwRunBtn = document.getElementById( 'blt-mw-run' );
	if ( mwRunBtn ) {
		mwRunBtn.addEventListener( 'click', function () {
			var status = document.getElementById( 'blt-mw-status' );
			mwRunBtn.disabled = true;
			setMessage( status, cfg.i18n.malScan, false );

			post( 'blt_secure_malware_scan_run', {} ).then( function ( json ) {
				if ( json.success ) {
					window.location.reload();
				} else {
					mwRunBtn.disabled = false;
					setMessage( status, ( json.data && json.data.message ) || cfg.i18n.scanError, true );
				}
			} ).catch( function () {
				mwRunBtn.disabled = false;
				setMessage( status, cfg.i18n.scanError, true );
			} );
		} );
	}

	// IOC feed sync (Advanced tab).
	var iocRunBtn = document.getElementById( 'blt-ioc-run' );
	if ( iocRunBtn ) {
		iocRunBtn.addEventListener( 'click', function () {
			var status = document.getElementById( 'blt-ioc-status' );
			iocRunBtn.disabled = true;
			setMessage( status, cfg.i18n.iocSync, false );

			post( 'blt_secure_ioc_sync_run', {} ).then( function ( json ) {
				if ( json.success ) {
					window.location.reload();
				} else {
					iocRunBtn.disabled = false;
					setMessage( status, ( json.data && json.data.message ) || cfg.i18n.scanError, true );
				}
			} ).catch( function () {
				iocRunBtn.disabled = false;
				setMessage( status, cfg.i18n.scanError, true );
			} );
		} );
	}

	// Timeline: poll Cloudflare, then reload to render the merged view.
	var tlRunBtn = document.getElementById( 'blt-tl-run' );
	if ( tlRunBtn ) {
		tlRunBtn.addEventListener( 'click', function () {
			var status = document.getElementById( 'blt-tl-status' );
			tlRunBtn.disabled = true;
			setMessage( status, cfg.i18n.polling, false );

			post( 'blt_secure_timeline_poll_run', {} ).then( function ( json ) {
				if ( json.success ) {
					window.location.reload();
				} else {
					tlRunBtn.disabled = false;
					setMessage( status, ( json.data && json.data.message ) || cfg.i18n.scanError, true );
				}
			} ).catch( function () {
				tlRunBtn.disabled = false;
				setMessage( status, cfg.i18n.scanError, true );
			} );
		} );
	}

	// Baseline integrity check.
	var blRunBtn = document.getElementById( 'blt-bl-run' );
	if ( blRunBtn ) {
		blRunBtn.addEventListener( 'click', function () {
			var status = document.getElementById( 'blt-bl-status' );
			blRunBtn.disabled = true;
			setMessage( status, cfg.i18n.baseScan, false );

			post( 'blt_secure_baseline_scan_run', {} ).then( function ( json ) {
				if ( json.success ) {
					window.location.reload();
				} else {
					blRunBtn.disabled = false;
					setMessage( status, ( json.data && json.data.message ) || cfg.i18n.scanError, true );
				}
			} ).catch( function () {
				blRunBtn.disabled = false;
				setMessage( status, cfg.i18n.scanError, true );
			} );
		} );
	}

	// Health Check: filter results by status (click a tally chip to show only
	// pass/warn/fail/skip; click the active one again to show all).
	var hcFilters = document.querySelectorAll( '.blt-hc-filter' );
	if ( hcFilters.length ) {
		var hcActive = null;

		var applyHealthFilter = function ( status ) {
			hcActive = status;
			var lists = document.querySelectorAll( '.blt-hc .blt-hc-list' );
			var anyRowVisible = false;
			lists.forEach( function ( ul ) {
				var anyVisible = false;
				ul.querySelectorAll( '.blt-hc-item' ).forEach( function ( li ) {
					var match = ! status || li.getAttribute( 'data-status' ) === status;
					li.hidden = ! match;
					if ( match ) {
						anyVisible = true;
					}
				} );
				ul.hidden = ! anyVisible;
				if ( anyVisible ) {
					anyRowVisible = true;
				}
				var heading = ul.previousElementSibling;
				while ( heading && ! heading.classList.contains( 'blt-hc-cat' ) ) {
					heading = heading.previousElementSibling;
				}
				if ( heading ) {
					heading.hidden = ! anyVisible;
				}
			} );
			var empty = document.querySelector( '.blt-hc-noresults' );
			if ( empty ) {
				empty.hidden = anyRowVisible || ! status;
			}
			hcFilters.forEach( function ( chip ) {
				var on = !! status && chip.getAttribute( 'data-filter' ) === status;
				chip.classList.toggle( 'is-active', on );
				chip.setAttribute( 'aria-pressed', on ? 'true' : 'false' );
			} );
		};

		var toggleHealthFilter = function ( chip ) {
			var status = chip.getAttribute( 'data-filter' );
			applyHealthFilter( hcActive === status ? null : status );
		};

		hcFilters.forEach( function ( chip ) {
			chip.addEventListener( 'click', function () {
				toggleHealthFilter( chip );
			} );
			chip.addEventListener( 'keydown', function ( event ) {
				if ( 'Enter' === event.key || ' ' === event.key || 'Spacebar' === event.key ) {
					event.preventDefault();
					toggleHealthFilter( chip );
				}
			} );
		} );
	}

	// Health Check: one-click fixes. Apply the remediation server-side, then
	// reload so the score, tallies, and results re-render from the fresh scan.
	document.querySelectorAll( '.blt-hc-fix' ).forEach( function ( btn ) {
		btn.addEventListener( 'click', function () {
			var original = btn.textContent;
			btn.disabled = true;
			btn.textContent = cfg.i18n.working;
			post( 'blt_secure_health_fix', { check: btn.getAttribute( 'data-check' ) } ).then( function ( json ) {
				if ( json.success ) {
					window.location.reload();
				} else {
					btn.disabled = false;
					btn.textContent = ( json.data && json.data.message ) || cfg.i18n.error;
					setTimeout( function () {
						btn.textContent = original;
					}, 3000 );
				}
			} ).catch( function () {
				btn.disabled = false;
				btn.textContent = cfg.i18n.error;
				setTimeout( function () {
					btn.textContent = original;
				}, 3000 );
			} );
		} );
	} );

	// Whitelist: ignore / restore scanner findings (event-delegated so it
	// works for every finding row across all three scanner sections). Reload
	// on success so the section scoreboard, notices, and "Ignored findings"
	// panel all re-render consistently from the server (matching the rest of
	// the admin UI); surface a short error on the button on failure.
	function whitelistAction( btn, action, data ) {
		var original = btn.textContent;
		btn.disabled = true;
		post( action, data ).then( function ( json ) {
			if ( json.success ) {
				window.location.reload();
			} else {
				btn.disabled = false;
				btn.textContent = ( json.data && json.data.message ) || cfg.i18n.error;
				setTimeout( function () {
					btn.textContent = original;
				}, 4000 );
			}
		} ).catch( function () {
			btn.disabled = false;
			btn.textContent = cfg.i18n.error;
			setTimeout( function () {
				btn.textContent = original;
			}, 2500 );
		} );
	}

	document.addEventListener( 'click', function ( event ) {
		if ( ! event.target.closest ) {
			return;
		}
		var ignoreBtn = event.target.closest( '.blt-wl-ignore' );
		if ( ignoreBtn ) {
			event.preventDefault();
			whitelistAction( ignoreBtn, 'blt_secure_whitelist_add', {
				fingerprint: ignoreBtn.getAttribute( 'data-fp' ),
				scanner: ignoreBtn.getAttribute( 'data-scanner' ) || '',
				label: ignoreBtn.getAttribute( 'data-label' ) || ''
			} );
			return;
		}
		var restoreBtn = event.target.closest( '.blt-wl-restore' );
		if ( restoreBtn ) {
			event.preventDefault();
			whitelistAction( restoreBtn, 'blt_secure_whitelist_remove', {
				fingerprint: restoreBtn.getAttribute( 'data-fp' )
			} );
			return;
		}
		// Malware finding: delete the flagged file after an explicit confirm.
		var deleteBtn = event.target.closest( '.blt-mw-delete' );
		if ( deleteBtn ) {
			event.preventDefault();
			var path = deleteBtn.getAttribute( 'data-path' ) || '';
			if ( ! window.confirm( cfg.i18n.confirmDelete.replace( '%s', path ) ) ) {
				return;
			}
			whitelistAction( deleteBtn, 'blt_secure_malware_delete', {
				fingerprint: deleteBtn.getAttribute( 'data-fp' )
			} );
		}
	} );

	// Deploy / remove cards. runCard() returns a Promise<boolean> so the
	// per-card buttons and the "Deploy all" runner share one code path.
	function cardExtra( card ) {
		var extra = {};
		var paranoia = card.querySelector( '.blt-paranoia' );
		var threshold = card.querySelector( '.blt-threshold' );
		var countries = card.querySelector( '.blt-countries' );
		var loginOnly = card.querySelector( '.blt-country-login-only' );
		if ( paranoia ) {
			extra.paranoia = paranoia.value;
		}
		if ( threshold ) {
			extra.score_threshold = threshold.value;
		}
		if ( countries ) {
			extra.countries = countries.value;
		}
		if ( loginOnly ) {
			extra.login_only = loginOnly.checked ? '1' : '0';
		}
		return extra;
	}

	function runCard( card, action, extra ) {
		var message = card.querySelector( '.blt-card-message' );
		var badge = card.querySelector( '.blt-badge' );
		var buttons = card.querySelectorAll( 'button' );

		buttons.forEach( function ( b ) {
			b.disabled = true;
		} );
		setMessage( message, cfg.i18n.working, false );

		var data = { feature: card.getAttribute( 'data-feature' ) };
		Object.keys( extra || {} ).forEach( function ( k ) {
			data[ k ] = extra[ k ];
		} );

		return post( action, data ).then( function ( json ) {
			buttons.forEach( function ( b ) {
				b.disabled = false;
			} );
			if ( json.success ) {
				setMessage( message, json.data.message, false );
				if ( badge ) {
					var deployed = 'blt_secure_cf_deploy' === action;
					badge.textContent = deployed ? cfg.i18n.deployed : cfg.i18n.removed;
					badge.className = 'blt-badge' + ( deployed ? ' blt-badge-ok' : '' );
				}
				return true;
			}
			if ( json.data && json.data.skipped ) {
				// Plan-budget refusal: nothing was changed; explain, don't alarm.
				setMessage( message, json.data.message, false );
				return 'skipped';
			}
			setMessage( message, json.data.message, true );
			return false;
		} ).catch( function () {
			buttons.forEach( function ( b ) {
				b.disabled = false;
			} );
			setMessage( message, cfg.i18n.error, true );
			return false;
		} );
	}

	document.querySelectorAll( '.blt-card[data-feature]' ).forEach( function ( card ) {
		var deployBtn = card.querySelector( '.blt-deploy' );
		if ( deployBtn ) {
			deployBtn.addEventListener( 'click', function () {
				runCard( card, 'blt_secure_cf_deploy', cardExtra( card ) );
			} );
		}

		var removeBtn = card.querySelector( '.blt-remove' );
		if ( removeBtn ) {
			removeBtn.addEventListener( 'click', function () {
				runCard( card, 'blt_secure_cf_remove', {} );
			} );
		}
	} );

	// Bot Fight Mode: its own card, outside the data-feature set, so "Deploy
	// all" can never reach it. Turn on / Revert only.
	var botCard = document.getElementById( 'blt-bot-fight' );
	if ( botCard ) {
		var botRun = function ( enable ) {
			var message = botCard.querySelector( '.blt-card-message' );
			var badge = botCard.querySelector( '.blt-card-status .blt-badge' );
			var buttons = botCard.querySelectorAll( 'button' );
			buttons.forEach( function ( b ) {
				b.disabled = true;
			} );
			setMessage( message, cfg.i18n.working, false );
			post( 'blt_secure_cf_bot_fight', { enable: enable ? '1' : '0' } ).then( function ( json ) {
				var on = json.success ? !! json.data.enabled : ! enable;
				botCard.querySelector( '.blt-bot-enable' ).disabled = false;
				botCard.querySelector( '.blt-bot-revert' ).disabled = ! on;
				if ( json.success ) {
					setMessage( message, json.data.message, false );
					if ( badge ) {
						badge.textContent = on ? cfg.i18n.botOn : cfg.i18n.botOff;
						badge.className = 'blt-badge' + ( on ? ' blt-badge-ok' : '' );
					}
					return;
				}
				setMessage( message, json.data.message, true );
			} ).catch( function () {
				buttons.forEach( function ( b ) {
					b.disabled = false;
				} );
				setMessage( message, cfg.i18n.error, true );
			} );
		};
		botCard.querySelector( '.blt-bot-enable' ).addEventListener( 'click', function () {
			botRun( true );
		} );
		botCard.querySelector( '.blt-bot-revert' ).addEventListener( 'click', function () {
			botRun( false );
		} );
	}

	// Deploy all: run every card sequentially (Cloudflare rate-limits bursts)
	// except Access (opt-in only — it changes how you sign in) and country
	// blocking when no valid country codes are listed. All card buttons are
	// locked for the whole run so a mid-run Remove can't be silently undone
	// when the queue reaches that card.
	var deployAllBtn = document.getElementById( 'blt-cf-deploy-all' );
	if ( deployAllBtn ) {
		deployAllBtn.addEventListener( 'click', function () {
			var status = document.getElementById( 'blt-cf-deploy-all-status' );
			var queue = Array.prototype.slice.call( document.querySelectorAll( '.blt-card[data-feature]' ) ).filter( function ( card ) {
				var feature = card.getAttribute( 'data-feature' );
				if ( 'access' === feature ) {
					return false;
				}
				if ( 'country_block' === feature ) {
					// Mirror the server-side sanitizer: queue the card only when
					// at least one token is a plausible country code, so junk-only
					// input is skipped rather than reported as a failed card.
					var input = card.querySelector( '.blt-countries' );
					return !! input && input.value.split( /[\s,]+/ ).some( function ( code ) {
						return /^(?:[a-z]{2}|t1)$/i.test( code );
					} );
				}
				return true;
			} );
			var total = queue.length;
			var failures = 0;
			var skipped = 0;

			deployAllBtn.disabled = true;
			var locked = [];
			document.querySelectorAll( '.blt-card[data-feature] button' ).forEach( function ( b ) {
				if ( ! b.disabled ) {
					b.disabled = true;
					locked.push( b );
				}
			} );

			function next() {
				if ( ! queue.length ) {
					locked.forEach( function ( b ) {
						b.disabled = false;
					} );
					deployAllBtn.disabled = false;
					if ( failures ) {
						setMessage( status, cfg.i18n.deployAllFail.replace( '%s', String( failures ) ), true );
					} else if ( skipped ) {
						setMessage( status, cfg.i18n.deployAllSkip.replace( '%s', String( skipped ) ), false );
					} else {
						setMessage( status, cfg.i18n.deployAllDone, false );
					}
					return;
				}
				setMessage( status, cfg.i18n.deployAllStep.replace( '%1$s', String( total - queue.length + 1 ) ).replace( '%2$s', String( total ) ), false );
				var card = queue.shift();
				runCard( card, 'blt_secure_cf_deploy', cardExtra( card ) ).then( function ( ok ) {
					if ( 'skipped' === ok ) {
						skipped++;
					} else if ( ! ok ) {
						failures++;
					}
					next();
				} );
			}

			next();
		} );
	}
}() );
