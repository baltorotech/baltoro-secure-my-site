=== Baltoro Secure My Site – Security Hardening, 2FA & Login Protection ===
Contributors: baltorotech
Tags: security, firewall, malware scanner, 2fa, limit login attempts
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.2.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Secure WordPress in minutes: a firewall, malware scan, two-factor login (2FA), login limits and your approval for every new admin.

== Description ==

Worried your WordPress site could get hacked? Most break-ins start with a guessed or stolen password, a known flaw in a plugin, or a weak setting the attacker can use, and end with a backdoor file or a new administrator account that the attacker controls. Baltoro Secure My Site blocks every step of that attack:

* **Blocks attacks with a firewall.** SQL injection, cross-site scripting, path traversal and attack tools are stopped before WordPress and your plugins see them. It never blocks administrators, and a watch-only mode lets you try it first.
* **Scans for malware.** Finds backdoors, web shells, injected scripts and PHP hidden in uploads, on your own server, and tells you what to do. Nothing is changed or deleted for you.
* **Stops brute force attacks.** It limits login attempts on every login path and locks out password guessers, without locking you out.
* **Adds two-factor authentication (2FA).** A stolen password is no longer enough to log in.
* **Stops hidden admin accounts.** Every new admin, and every role upgrade, gets no extra powers until you approve it with the authenticator app on your phone. A hacker who gets in can't quietly make themselves an administrator.
* **Closes common WordPress holes.** Turn off XML-RPC, lock the file editor, hide usernames, add security headers and block PHP in uploads, each with one click.
* **Shows how safe your site is.** A security score out of 100 tells you what to fix, in plain words.

It takes about five minutes to set up, works with WooCommerce, and needs no account, no API key and no cloud service. Everything runs on your own site, with no tracking. New firewall rules and malware signatures, signed by BaltoroTech, are an optional download you switch on with one box.

= Security score and one-click fixes =

* A score out of 100 on the Security dashboard, with every check explained in plain words.
* A Security score widget on your WordPress dashboard: your score, the three things that matter most, when it was last checked, and a Recheck now button. Only admins see it, and each can hide it under Screen Options.
* A Fix button next to anything the plugin can fix for you, and clear steps for anything it can't.
* A one-step setup screen after you activate the plugin, with the safe settings ticked for you.
* Nothing changes on its own after an update. You choose what to turn on.

= Login protection =

* Limits failed logins on every login path: the login form, XML-RPC, the REST API with application passwords, and WooCommerce.
* Locks out an IP address after a few failures (IPv6 by network), with lockouts that double on each repeat, up to one day.
* Locks an account after many failures from anywhere, but never on a browser you have logged in with before, so attackers can't lock you out.
* Treats tries at common names like "admin" as extra suspicious.
* Shows one generic message for any wrong username or password, and takes the same time either way.
* Works behind Cloudflare or a load balancer once you list them as trusted proxies.
* Allow list for your own IP addresses or ranges.

= Two-factor login =

* Authenticator apps (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden and others), with the QR code drawn in your browser so the secret never leaves your site.
* Codes by email for people without an app, and 10 one-time backup codes for a lost phone.
* Required for administrators by default, with a 7-day grace period. After that, admins who haven't set up an app get a code by email each time they log in.
* Wrong codes count as failed logins, so the lockout rules apply to them too.
* XML-RPC and the REST API refuse a password alone for two-factor accounts. Application passwords keep working.
* Admins can reset two-factor for a user who lost their phone. Turning off your own app needs a current code.
* Locked out? Add `define( 'SWPH_RECOVERY_MODE', true );` to wp-config.php to pause two-factor, then remove it once you're back in.

= Owner approval for new admins =

* Once you turn approvals on, any new account or role change with more than subscriber powers gets nothing until you, the site owner, approve it with your authenticator app.
* Catches every route: the Users screen, plugins, the REST API, XML-RPC, and accounts written straight into the database.
* Each approval is signed with a key kept in wp-config.php, so editing the database can't fake one. A later role change, or a password or email changed straight in the database, needs approving again.
* If a plugin adds capabilities to a role, members keep their old powers and the new ones wait for your approval.
* Only you can switch this plugin off or change your own account, so a stolen admin session can't take over.
* Authenticator secrets are encrypted with the same key once approvals are on.
* A small must-use plugin keeps the check running even if this plugin's files are tampered with.
* Not available on multisite networks yet.
* Subscribers and shop customers pass automatically. Open registration can't hand out admin roles.
* You get an email when something is waiting. The email only links to the Approvals page; it can't approve anything by itself.

= Hardening switches =

* XML-RPC: limit it (no multicall, method lists or pingbacks, so Jetpack and the WordPress app keep working) or turn it off.
* Hide the REST API user list from visitors, or close the whole REST API to visitors.
* Block ?author= scans, author sitemaps and author names in embeds, so usernames stay private.
* Turn off pingbacks and trackbacks.
* Turn off the theme and plugin file editor, use HTTPS for logins and the admin area, and hide PHP errors from visitors.
* Security headers: nosniff, Referrer-Policy, clickjacking protection, no X-Powered-By, and HSTS on HTTPS sites. Each one has its own switch.
* Lock the sign-up settings, so a plugin bug can't open registration to new administrators.
* Allow application passwords only for the roles you choose, or turn them off.
* Optional custom login address. It is off by default and labelled as obscurity, so it adds no points to your score.

= Server rules (.htaccess) =

* Block PHP files in uploads and direct access to wp-includes.
* Protect wp-config.php, .htaccess, readme.html, license.txt and install.php.
* Turn off folder listings, and block backups, logs, database dumps, .git and .env files.
* Rules go in one marked block. The plugin checks your site still loads after each change, and puts the old file back if it doesn't. Switching the plugin off takes the rules out, and switching it back on restores them.
* On nginx, the plugin shows rules you can give your host.

= Firewall =

* Checks every request before WordPress and your other plugins act on it, and blocks SQL injection, cross-site scripting, path traversal, PHP code injection, Log4Shell and Shellshock probes, known attack tools and probes for config and backup files.
* 15 built-in rules that need no outside service. They check visitors and accounts that can't write posts, such as subscribers and shop customers, so editors are never blocked for writing about code, and administrators are never checked at all. Password fields are never read.
* Watch-only mode lists what would be blocked without blocking it, so you can try it on a busy shop first.
* Every rule has its own off switch, and each blocked request is listed with a button to turn its rule off. The matched text is never stored.
* Optional rule updates for connected sites: connect your site (free) and tick one box to get new rules for specific plugin and theme flaws, signed by BaltoroTech. Rules for flaws that are being attacked right now are sent at once. A new rule only watches for its first 7 days unless its flaw is under attack.
* Optional extended protection: one switch makes PHP run the firewall before WordPress starts (through `auto_prepend_file`, set in .htaccess or .user.ini), so it also guards PHP files that never load WordPress, such as old scripts left in a plugin folder. Where the plugin can't set it, the page shows the one line to add or send to your host. Switching it off, or deactivating the plugin, takes it out again.
* Addresses you list, such as an uptime monitor, are never checked. `define( 'SWPH_DISABLE_FIREWALL', true );` in wp-config.php switches the firewall off, and `SWPH_DISABLE_REMOTE_RULES` switches off only the downloaded rules.

= Malware scan =

* Reads your plugins, themes, uploads and the PHP files in your site's main folder, and looks for backdoors, web shells, obfuscated code, PHP hidden in uploads or images, and injected scripts.
* 11 built-in signatures plus a check for PHP files in uploads. It runs on your own server, a few seconds at a time, so it works on cheap shared hosting, and it never changes or deletes a file.
* Each suspicious file is listed with the line that matched and what to do next. Mark a file as safe and it stays quiet until its content changes.
* Scan when you press the button, or every week or every day. A scheduled scan emails the site owner when it finds something new.
* Rule updates (see Firewall) also bring new signatures.
* On multisite, only super admins can run the scan or see what it found. `define( 'SWPH_DISABLE_MALWARE', true );` in wp-config.php switches the scan off.

= Signs of tampering =

* Finds administrator accounts that are hidden from the Users screen, a common sign of a hacked site.
* Lists must-use plugins and drop-ins, and flags any new or changed file after you review them.
* Compares WordPress core files with the official checksums from WordPress.org when you press the button, or daily if you turn that on.
* Checks file permissions, and points out unused plugins and themes.

= Settings =

* Security: your score, the checks, and one-click fixes.
* Baltoro Security > Hardening: every hardening switch on one screen.
* Baltoro Security > Approvals: turn on approvals and review accounts waiting for you.
* Baltoro Security > Email & push alerts: turn on browser alerts for urgent security events, one browser at a time.
* Baltoro Security > Settings: tell the plugin about Cloudflare or another proxy, list your own addresses so they are never locked out, and choose whether the plugin updates itself (off until you tick it).
* Baltoro Security > Pro: what the optional Pro add-on adds.
* Your profile: set up an authenticator app, email codes and backup codes.

= Need more? =

Baltoro Secure My Site Pro is an optional paid add-on that watches your site for you:

* Alerts in Slack or any webhook for the security events you choose.
* Sudo mode: your password and 2FA code asked again before risky changes, plus trusted devices.
* A full year of activity history you can export.
* Safe SVG uploads.

Everything in this free plugin stays free, with no limits or time-outs. [See Pro](https://baltorotech.com/plugins/baltoro-secure-my-site-pro/)

== Installation ==

1. Install and activate the plugin.
2. Open your profile and set up an authenticator app under Two-factor login. Save the backup codes somewhere safe.
3. The setup screen opens after activation. Keep the ticked settings and press Apply.
4. If your site uses Cloudflare or another proxy, choose it under Baltoro Security > Settings.
5. Go to Baltoro Security > Approvals, tick the existing accounts you trust, enter a code from your app and turn approvals on.

== Frequently Asked Questions ==

= How do I secure my WordPress site with this plugin? =

Install it, set up an authenticator app on your profile, and turn on approvals under Baltoro Security > Approvals. From then on, password guessing is blocked, logging in needs a code from your phone, and no new administrator can appear without your approval. Keep WordPress, your theme and your plugins up to date as well.

= I use Wordfence. Can I switch, or run both? =

Both can run on the same site, but two firewalls and two login checks only add work and can ask for two codes at login, so most people pick one. To switch: install this plugin and run its setup, set its firewall to watch-only for a few days and check Baltoro Security > Firewall for anything you expected to get through, then switch it to Block attacks and deactivate Wordfence. Two-factor settings don't carry over, so set up your authenticator app again on your profile before you deactivate Wordfence's login security. If Wordfence's extended protection is on, remove it in Wordfence's firewall settings before you turn on this plugin's; this plugin never replaces another plugin's.

= What is the baltoro-firewall.php file next to my .htaccess? =

It appears when you turn on extended protection on Baltoro Security > Firewall. PHP runs it before every request so the firewall can check visitors before WordPress loads. It does nothing unless the plugin is installed and the feature is on, and it stays after you delete the plugin so that a server that still remembers the old setting for a few minutes finds the file rather than showing an error. Delete it only when neither .htaccess nor .user.ini in that folder has a "BEGIN SWPH firewall" block any more, and five minutes have passed.

If you move your site to another folder or server, or make a staging copy, switch extended protection off first and on again afterwards (on each copy), because the setting holds the full path to this file. The plugin warns you when a copy still points at the original site's file.

= The firewall blocks everything and I can't log in. What do I do? =

Delete the file wp-content/swph-firewall/config.php (by FTP or your host's file manager). That switches extended protection off at once. Then add `define( 'SWPH_DISABLE_FIREWALL', true );` to wp-config.php to switch the whole firewall off, log in, and turn off the rule that caused it on Baltoro Security > Firewall.

= Will it slow down my site? =

No. Its checks run when someone logs in or when WordPress checks an account's powers, and they are small. The security score runs when you open the Security page or press Recheck now; the dashboard widget shows the saved result, refreshed when a setting changes or after 12 hours. The core file check runs only when you press its button, unless you turn on the daily check.

= Do I need an account or an API key? =

No. There is nothing to sign up for. The plugin works entirely on your own site. Connecting your site to BaltoroTech for email alerts is optional and free; skip it and every protection still works.

= I'm locked out. What now? =

Add `define( 'SWPH_RECOVERY_MODE', true );` to wp-config.php. That pauses lockouts, two-factor, approvals, the hardening switches and the custom login address, so you can log in and fix things. Remove the line when you're done.

= I forgot my custom login address =

Add `define( 'SWPH_DISABLE_LOGINURL', true );` to wp-config.php, log in at wp-login.php, and check the address under Baltoro Security > Hardening. You also got it by email when you set it.

= Something broke after I turned on a switch =

Each switch can be turned off again under Baltoro Security > Hardening. If you can't reach the dashboard, add `define( 'SWPH_DISABLE_HARDENING', true );` to wp-config.php to pause them all. The .htaccess rules are undone automatically if the site stops loading, and they also go when you switch the plugin off.

= Does deleting the plugin leave anything behind? =

No, it removes its settings, the lines it wrote to wp-config.php and its block in .htaccess. If you added the `SWPH_GATE_KEY` line by hand, remove that line yourself.

= Does it work with WooCommerce? =

Yes. Shop customers count as basic accounts, so they never need approval, and login limits cover the My Account form.

= Do login limits cover single sign-on (SSO)? =

No. Login limits do not cover sign-ins through Jetpack SSO or other services that handle logins separately. Those services check their own logins.

= Does it work on multisite? =

Login protection and two-factor login do. Owner approvals are not available on multisite yet.

= What does it change in my files? =

Only what you turn on, always inside clearly marked comments, and always checking your site still loads afterwards, undoing the change if it doesn't:

* Approvals add one line, `SWPH_GATE_KEY`, to wp-config.php, and copy a small file to wp-content/mu-plugins so approvals keep working if the plugin's files are tampered with.
* Hiding PHP errors adds `WP_DEBUG_DISPLAY` to wp-config.php.
* Server rules go in a marked block at the top of .htaccess.

Every other switch works without touching files. Deleting the plugin removes all of it.

= What does Connect share? =

Nothing, unless you press Allow & Continue on the "Never miss a security threat" screen. Skip it and nothing is sent, ever; the plugin works the same. If you allow it:

* **connect.baltorotech.com** (BaltoroTech, run on Cloudflare) gets your name and email address as you entered them; the site address and title; WordPress and PHP versions (major.minor); the plugin version and whether Pro is active; the site language; whether it is a multisite network; the web server type (Apache, nginx, LiteSpeed or other); your security score and which protections are on; and, unless you switch it off, the names, slugs and versions of your installed plugins and themes. The same details (without your name and email, unless you changed them) are sent once a week, and a short note when the plugin is deactivated, reactivated or deleted. Never your users, other email addresses, visitors' IP addresses, passwords or settings values.
* **rules.baltorotech.com** (BaltoroTech, run on Cloudflare) serves the signed firewall rules and malware signatures when Rule updates are on. Each download carries your site's key (site ID and a signature), so only connected sites get the feed; nothing else about the site is sent with it.
* **Amazon SES**, our email provider, delivers the alert and confirmation emails BaltoroTech sends to the address you entered.
* **Browser push services** (such as Google, Mozilla or Apple, depending on your browser) deliver browser alerts, only if you turn push alerts on.

Your email address is used for security alerts about this site. It gets our newsletter (security news, tips and occasional offers, matched to your site) only if you also tick "Also send me the newsletter" and your address is confirmed (with the 6-digit code or a confirmation link); every newsletter has an unsubscribe link. Your email address is confirmed with a 6-digit code sent from your own site (or, if that doesn't arrive, through BaltoroTech). Disconnect on Baltoro Security > Settings > Connection asks BaltoroTech to delete your site's details and stops every request. Define `SWPH_DISABLE_CONNECT` as true in wp-config.php to remove Connect altogether. [Privacy policy](https://baltorotech.com/privacy/) and [terms](https://baltorotech.com/terms/).

= Does it contact any outside service? =

Only if you ask it to. If you connect your site (see "What does Connect share?"), it sends its details to connect.baltorotech.com when you press Allow & Continue and then once a week. The core file check asks api.wordpress.org, the service WordPress itself uses for updates, for the official file checksums. It sends your WordPress version and language (and, like every request WordPress makes, your site address in the user agent), and runs only when you press the button or turn on the daily check. It downloads signed firewall rules and malware signatures from rules.baltorotech.com only if your site is connected and you tick Rule updates on Baltoro Security > Firewall. The built-in firewall rules and malware signatures work without either. It also sends a support request to BaltoroTech when you press Send on Baltoro Security > Get help (see below). If you turn on browser alerts, urgent alerts go encrypted to your browser maker's push service (see below). Two-factor QR codes are drawn in your browser. The plugin sends emails from your own site: login codes, your new login address if you set one, notices to the site owner when an account is waiting for approval, an email to the site owner when a scheduled malware scan finds something new, and, if your site is connected, the security alerts you choose. Alert emails go through BaltoroTech only when your own site's email fails or did not deliver the confirmation code (see "Can I get security alerts by email?").

= Can I get security alerts by email? =

Yes, once your site is connected and you confirm your email address with the 6-digit code. On Baltoro Security > Email & push alerts choose any of: urgent alerts at once (malware found, a new admin waiting for approval, a protection switched off, this plugin deactivated; at most one of each kind an hour), a daily summary of attacks blocked and login lockouts (only on days when something happened), and a weekly security report with your score, attacks blocked, the malware scan and the next thing to fix. Emails are sent by your site's own email first. Only if that fails, and your address was also confirmed through BaltoroTech, they go through BaltoroTech's email service (Amazon SES), which receives just the kind of alert and its numbers, never names, other addresses or IP addresses. At most 20 alert emails a day.

= Can I get alerts in my browser or on my phone? =

Yes. On Baltoro Security > Email & push alerts, press "Turn on browser alerts on this browser" and allow notifications. You then get a notification when malware is found, a new admin is waiting for approval, a protection is switched off, this plugin is deactivated or the firewall sees an attack, at most one of each kind an hour. It needs your dashboard on HTTPS. Push goes from your site straight to your browser maker's push service (Google, Mozilla, Apple or Microsoft), encrypted so only your browser can read it, and only after you turn it on. Nothing goes to BaltoroTech. Remove a browser from the same page at any time.

= How do I get help? =

Go to Baltoro Security > Get help and describe the problem. The page shows exactly what will be included, and you can untick any part. Then choose: press Send privately to send it to BaltoroTech, who reply by email, or press Copy report and open the forum to ask in public on the WordPress.org support forum. The copied report leaves out your name and email.

= Is there a Pro version? =

Yes, an optional add-on for people who want alerts, a longer history and extra protections. The free plugin never gets locked or time-limited. The Pro page under Security lists what it adds; the plugin shows one small Pro line in its dashboard widget after two weeks, which you can hide for good. [See Pro](https://baltorotech.com/plugins/baltoro-secure-my-site-pro/)

== Privacy ==

The plugin stores, on your own site: hashed IP addresses and account IDs for counting failed logins (deleted after their time window), a browser cookie that marks devices you have logged in from, each user's two-factor settings, the last 100 requests the firewall blocked (time, IP address, path and rule, never the request's content), and the last malware scan's findings (file path, signature, matched line and a short excerpt). It sends no data anywhere else, except the WordPress version, language and site address sent to WordPress.org when you run the core file check, a support request when you send one, browser alerts you turn on, and, only if you press Allow & Continue on the Connect screen, the site details listed under "What does Connect share?" (see External services). For browser alerts it stores, per admin, the push address and keys of each browser you turned them on in.

Connect is opt-in. Nothing is sent before you press Allow & Continue, and Skip is final. When connected, the site keeps its BaltoroTech site key and the name and email you entered in its own database. The plugin adds a suggested paragraph to Settings > Privacy listing every field it sends and every service it uses.

== External services ==

This plugin connects to these services only when you take the action described.

**WordPress.org checksums API** (api.wordpress.org). Used by the core file check, when you press its button or turn on the daily check. Sends your WordPress version and language; WordPress adds your site address to the user agent. [Terms](https://wordpress.org/about/privacy/)

**BaltoroTech rule updates** (rules.baltorotech.com, run on Cloudflare). Used only when your site is connected (see BaltoroTech Connect) and you tick Rule updates on Baltoro Security > Firewall: the site then downloads one signed rules file twice a day, and when you press Check for new rules now. Each request carries the site ID and a signature made with your site's key, so BaltoroTech knows which connected site asked; no other details are sent, and the plugin replaces WordPress's usual user agent, so not your site address. Like any download, Cloudflare sees the site's IP address. Untick the box to stop it; downloaded rules stop running at once. If you disconnect, rules already downloaded keep working until the file's expiry date. [Privacy policy](https://baltorotech.com/privacy/) and [terms](https://baltorotech.com/terms/).

**BaltoroTech Connect** (connect.baltorotech.com, run on Cloudflare). Used only after you press Allow & Continue on the Connect screen. Sends your name and email as entered, the site address and title, WordPress, PHP and plugin versions, whether Pro is active, site language, multisite, web server type, security score, which protections are on, and (unless switched off) installed plugins and themes with versions. Sent again once a week, with a short note when the plugin is deactivated, reactivated or deleted. Requests carry the site's key and the plugin's own user agent. BaltoroTech sends alert and confirmation emails through **Amazon SES**; push alerts, if you turn them on, go through your browser's push service. Disconnect on Baltoro Security > Settings deletes your details. [Privacy policy](https://baltorotech.com/privacy/) and [terms](https://baltorotech.com/terms/).

**BaltoroTech support** (support.baltorotech.com, run on Cloudflare). Used only when you press Send privately on Baltoro Security > Get help and have ticked the consent box. Sends your message, the name and email you entered, and the site details you left ticked on that page: site address; WordPress, PHP, database and web server versions and settings; which protections are on; your security score and the names of checks not passing; active plugins and theme with versions; and recent debug-log lines that mention this plugin. Passwords, keys, wp-config.php values, your custom login address, IP lists and other users are never included. We use it only to answer you, keep it for 90 days, and do not store your IP address. Nothing is ever sent in the background. Define `SWPH_DISABLE_SUPPORT` as true in wp-config.php to remove the page. [Privacy policy](https://baltorotech.com/privacy/) and [terms](https://baltorotech.com/terms/).

**Browser push services** (Google Firebase Cloud Messaging, Mozilla Push Service, Apple Push Notification service, Windows Push Notification Services). Used only after an admin presses "Turn on browser alerts on this browser" on Baltoro Security > Email & push alerts. When an urgent security event happens, your site sends a short alert, encrypted so only that browser can read it, to the push service of the browser maker you chose; nothing goes to BaltoroTech. The push service sees your site's IP address and the browser's push address. Remove the browser on the same page to stop it. [Google](https://policies.google.com/privacy), [Mozilla](https://www.mozilla.org/privacy/firefox/), [Apple](https://www.apple.com/legal/privacy/), [Microsoft](https://privacy.microsoft.com/privacystatement).

== Credits ==

* QR codes are drawn with qrcode-generator by Kazuhiko Arase, MIT license.

== Screenshots ==

1. The plugin dashboard: your score out of 100, what to do first, and a Fix button for each item.
2. Approvals: new admins and role upgrades wait here until you approve them with your authenticator app.
3. The firewall: block attacks or only watch, with the attacks it stopped today and this week.
4. Recently blocked requests, each with the rule that caught it and a button to turn that rule off.
5. A malware scan that found a backdoor in uploads, with the line it matched and what to do next.
6. The two-factor step at login, with a backup-code fallback.
7. Setting up the authenticator app from your profile.
8. The security score widget on your WordPress dashboard.
9. Settings: visitor addresses behind Cloudflare or a proxy, and addresses that are never locked out.

== Changelog ==

= 1.2.0 =
* New: a firewall (Baltoro Security > Firewall) that blocks SQL injection, cross-site scripting, path traversal, code injection and attack tools before WordPress and other plugins act on a request. It never checks administrators, has a watch-only mode, an allow list and an off switch for every rule. The setup screen and security score offer to turn it on.
* New: Connect your site (optional, opt-in): email alerts about threats to your site, built for its own plugins, themes and setup. Shown once as the first step of setup, or once on the plugin's pages after updating; Skip is final and the plugin works the same. Your address is confirmed with a code. Disconnect any time on Baltoro Security > Settings.
* New: optional, signed rule updates for specific plugin and theme flaws, for connected sites. Off until you connect your site and tick the box. The built-in rules and signatures always run.
* New: a malware scan (Baltoro Security > Malware scan) for backdoors, web shells, obfuscated code and PHP hidden in uploads. Run it with a button or every week; a scheduled scan emails the site owner about new findings. Nothing is ever changed or deleted.
* New: optional extended protection runs the firewall before WordPress loads, on Apache, LiteSpeed and PHP-FPM servers.
* New: an unticked option on the setup screen and in Baltoro Security > Settings to keep this plugin updated automatically, using WordPress's own auto-update switch. A new score check lists plugins that don't update themselves.
* New: email alerts for connected sites (Baltoro Security > Email & push alerts): urgent alerts at once, a daily summary of attacks blocked and lockouts, and a weekly security report. Sent by your site's own email first; only if that fails, through BaltoroTech to your confirmed address. Every email has an unsubscribe link.
* New: browser alerts (Baltoro Security > Email & push alerts). Turn them on per browser to get a notification when malware is found, a new admin waits for approval, a protection is switched off, the plugin is deactivated or an attack is under way. Sent from your site straight to the browser maker's push service; nothing goes to BaltoroTech.
* New: when Wordfence is also active, the Firewall and Malware scan screens say so and explain how to keep just one, and this plugin's scheduled scan runs at a different time of day from Wordfence's.
* Fix: two-factor login works when Wordfence is also active. Wordfence checks the password before it sends the login form, and that check was refused, so people who use this plugin's two-factor login could not log in while Wordfence's CAPTCHA, two-factor login or passkeys were on.
* Changed: a new look. Every plugin screen opens with the plugin's own header, logo and tabs, the score is drawn as a gauge, and the dashboard widget carries the plugin's name and logo. The menu item is now called Baltoro Security, with the shield logo as its icon.

= 1.1.4 =
* New: Baltoro Security > Get help. Describe your problem and choose how to get help: ask on the WordPress.org forum (the page copies a report of your site's setup, without your name or email, for you to paste), or send it privately to BaltoroTech. You see exactly what is sent, can untick any part, and nothing leaves your site until you click Send. No passwords, keys or IP addresses are included, and your name and reply email are only sent if you choose to send privately. Hide the page with the SWPH_DISABLE_SUPPORT constant.
* New: a Baltoro Security > Pro page that explains the optional paid add-on, and one quiet line about it at the bottom of the dashboard widget. The line shows only to people who manage the plugin, only from 14 days after install, and each person can dismiss it. Everything in the free plugin stays free.

= 1.1.3 =
* New for developers: two-factor hooks (swph_2fa_skip, swph_2fa_skipped and swph_2fa_form_fields) so an add-on can offer "don't ask for a code on this device". The second step can only be skipped on the login page, after the right password, and never over XML-RPC or the REST API.

= 1.1.2 =
* New: a Security score widget on the WordPress dashboard. It shows your score, the three most important things left to do, when the site was last checked, and a Recheck now button. Only people who manage the plugin see it. Hide it under Screen Options, or turn it off for a whole site with the swph_dashboard_widget filter.

= 1.1.1 =
* Fix: on OpenLiteSpeed servers, the file protections (wp-config.php, readme.html, license.txt, debug.log, log files, database dumps and backup files) now take effect. OpenLiteSpeed ignores the FilesMatch rules, so each one now also has a rewrite rule. OpenLiteSpeed applies .htaccess changes after a web server restart, and the plugin now says so.
* Fix: turning on owner approvals now takes effect on the very next page load on servers with PHP OPcache.
* Fix: the security score no longer shows a false problem for two-factor.
* Changed: clearer admin screens: a summary on the Security dashboard, plainer statuses, a tidier setup screen and approvals list, and backup codes you can download.
* New: Live Preview on WordPress.org opens straight on the setup screen and explains what the demo can't do.
* Tested with WordPress 7.2 on PHP 7.4 to 8.5, on Apache, Nginx and OpenLiteSpeed.

= 1.1.0 =
* New: security score on the Security dashboard, with one-click fixes and plain-language steps.
* New: one-step setup screen after activation.
* New: XML-RPC limits or off, REST API user list hidden, author scans blocked, pingbacks off.
* New: file editor off, PHP errors hidden from visitors, HTTPS for logins and the admin area.
* New: .htaccess rules with an automatic site check and rollback.
* New: security headers, each with its own switch, including HSTS on HTTPS sites.
* New: hidden administrator scan, must-use plugin and drop-in watch, core file check against WordPress.org.
* New: locked sign-up settings, application passwords by role, and an optional custom login address.
* Changed: proxy and allow-list settings moved to Baltoro Security > Settings.
* Tested with WordPress 7.2.
* Includes all 1.0.1 fixes.

= 1.0.1 =
* Tested with WordPress 7.2.
* Tidier database queries for the login counters.
* Clearer plugin description and FAQ.

= 1.0.0 =
* First public release.
* Login protection on every login path, with lockouts that can't be used to lock out the real owner.
* Two-factor login with authenticator apps, email codes and backup codes.
* Owner approval for new admins and role upgrades, signed with a key in wp-config.php.
* Cloudflare and proxy setup, and an allow list for your own addresses.
