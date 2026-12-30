=== Baltoro Secure My Site – Security Hardening, 2FA & Login Protection ===
Contributors: baltorotech
Tags: security, firewall, malware scanner, 2fa, limit login attempts
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.3.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

82 free protections: firewall, malware scan, two-factor login (2FA), login limits, hardening and your approval for every new admin.

== Description ==

**82 protections in one plugin, all free.** No locked features and no time limits. [See the full list](https://github.com/baltorotech/baltoro-secure-my-site/blob/main/HARDENING.md).

Worried your WordPress site could get hacked? Most break-ins start with a stolen password, a plugin flaw or a weak setting, and end with a backdoor or a new admin account. Baltoro Secure My Site blocks every step:

* **Blocks attacks with a firewall.** SQL injection, cross-site scripting, path traversal and attack tools are stopped before WordPress and your plugins see them. It never blocks administrators, and a watch-only mode lets you try it first.
* **Scans for malware.** Finds backdoors, web shells, injected scripts and PHP hidden in uploads, in your files and your database, on your own server, and tells you what to do. Nothing is changed or deleted for you.
* **Stops brute force attacks.** It limits login attempts on every login path and locks out password guessers, without locking you out.
* **Adds two-factor authentication (2FA).** A stolen password is no longer enough to log in.
* **Stops hidden admin accounts.** Every new admin, and every role upgrade, gets no extra powers until you approve it with the authenticator app on your phone. A hacker who gets in can't quietly make themselves an administrator.
* **Closes common WordPress holes.** Turn off XML-RPC, lock the file editor, hide usernames, add security headers and block PHP in uploads, each with one click.
* **Shows how safe your site is.** A security score out of 100 tells you what to fix, in plain words.

It takes about five minutes to set up, works with WooCommerce, and needs no account, no API key and no cloud service. Everything runs on your own site, with no tracking. New firewall rules and malware signatures, signed by BaltoroTech, are an optional download you switch on with one box.

= What's included =

* **Security score and one-click fixes.** A score out of 100 with every check explained in plain words, a dashboard widget for admins, a Fix button for anything the plugin can mend, and a guided setup after you activate.
* **Login protection.** Limits on failed logins across the login form, XML-RPC, the REST API and WooCommerce; lockouts that never trap you; trusted-proxy and allow-list support; an optional leaked-password check (only the first five characters of a password hash go to Have I Been Pwned, never the password); and an optional Cloudflare Turnstile CAPTCHA with your own free keys.
* **Two-factor login.** Authenticator apps with the QR code drawn in your browser so the secret never leaves your site, email codes, backup codes, and 2FA required for administrators by default.
* **Owner approval for new admins.** New admin accounts and role upgrades wait until you approve them with your authenticator app, covering every route including accounts written straight into the database. Each approval is signed with a key kept in wp-config.php.
* **Hardening switches.** XML-RPC, the REST API user list, author scans, security headers, the file editor, application passwords, an optional custom login address and more — each with one click.
* **Server rules (.htaccess).** Block PHP in uploads, protect sensitive files and turn off directory listings, with a safety check that restores your file if the site stops loading. On nginx the plugin shows the rules to give your host.
* **Firewall.** 31 built-in rules that need no outside service, on from the start on new installs, with watch-only mode, a per-rule off switch and optional signed rule updates for connected sites.
* **Malware scan.** Scans plugins, themes, uploads and your site's PHP for backdoors, web shells, obfuscated code and injected scripts, a few seconds at a time so it works on shared hosting, and never changes or deletes a file. It checks posts, settings, custom fields, comments and code snippets in the database too.
* **Activity log.** Who logged in, and which accounts, roles, application passwords, files, plugins, themes, settings, posts, media, comments and menus changed, kept for 30 days with filters and CSV export.
* **Signs of tampering.** Finds admin accounts hidden from the Users screen, compares core files with the official WordPress.org checksums, and checks file permissions and unused plugins and themes.

Everything else is optional and off until you choose it, and nothing changes on its own after an update.

= Need more? =

Baltoro Secure My Site Pro is an optional paid add-on that watches your site for you: alerts in Slack or any webhook, sudo mode with trusted devices, a full year of exportable activity history, and safe SVG uploads. All 82 protections in this free plugin stay free, with no limits or time-outs. [See Pro](https://baltorotech.com/plugins/baltoro-secure-my-site-pro/)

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

Both can run on the same site, but two firewalls and two login checks only add work and can ask for two codes at login, so most people pick one. To switch: install this plugin and run its setup, set its firewall (on from the start on new installs) to watch-only for a few days and check Baltoro Security > Firewall for anything you expected to get through, then switch it to Block attacks and deactivate Wordfence. Two-factor settings don't carry over, so set up your authenticator app again on your profile before you deactivate Wordfence's login security. If Wordfence's extended protection is on, remove it in Wordfence's firewall settings before you turn on this plugin's; this plugin never replaces another plugin's.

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

= The CAPTCHA won't let me log in =

Use the browser you last logged in to that account with: it doesn't need the CAPTCHA. Otherwise add `define( 'SWPH_DISABLE_CAPTCHA', true );` to wp-config.php, log in, and check the keys under Baltoro Security > Settings. If your server can't reach Cloudflare, or Cloudflare stops accepting your secret key, forms work without the CAPTCHA and the dashboard shows a notice. If only the visitor's browser can't load it, or you deleted the widget in Cloudflare, the form stays closed to them.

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

Login protection and two-factor login do. Activate the plugin for the whole network: one login works on every site of a network, so two-factor can only be required everywhere if the plugin runs everywhere. Someone who must use two-factor on one site is then asked for a code on whichever site they log in. Owner approvals are not available on multisite yet.

= I'm a web host. Can I set it up on many sites? =

Yes, with WP-CLI. Run `wp baltoro setup` as the user who owns the site's files. It turns on the firewall, a weekly malware scan and the hardening switches that are safe for any site, loads the home page and login page before and after, and puts everything back if one stops working. It skips multisite networks, sites with another security plugin and sites where someone has already set this plugin up, and it sends nothing about the site to anyone. `wp baltoro undo` reverses it. Add `--dry-run` to see what it would do.

= What does it change in my files? =

Only what you turn on, always inside clearly marked comments, and always checking your site still loads afterwards, undoing the change if it doesn't:

* Approvals add one line, `SWPH_GATE_KEY`, to wp-config.php, and copy a small file to wp-content/mu-plugins so approvals keep working if the plugin's files are tampered with.
* Hiding PHP errors adds `WP_DEBUG_DISPLAY` to wp-config.php.
* Server rules go in a marked block at the top of .htaccess.

Every other switch works without touching files. Deleting the plugin removes all of it.

= What does Connect share? =

Nothing, unless you press Allow & Continue on the "Never miss a security threat" screen. Skip it and nothing is sent, ever; the plugin works the same. If you allow it:

* **connect.baltorotech.com** (BaltoroTech, run on Cloudflare) gets your name and email address as you entered them; the site address and title; WordPress and PHP versions (major.minor); the plugin version and whether Pro is active; the site language; whether it is a multisite network; the web server type (Apache, nginx, LiteSpeed or other); your security score and which protections are on; and, unless you switch it off, the names, slugs and versions of your installed plugins and themes. The same details (without your name and email, unless you changed them) are sent once a week, and a short note when the plugin is deactivated, reactivated or deleted. Never your users, other email addresses, visitors' IP addresses, passwords or settings values.
* **rules.baltorotech.com** (BaltoroTech, run on Cloudflare) serves the signed firewall rules and malware signatures when Rule updates are on. Each download carries your site's key (site ID and a signature), so only connected sites get the feed; nothing else about the site is sent with it. The signed list of known plugin and theme flaws comes the same way when you turn on alerts on Baltoro Security > Vulnerabilities; it is compared on your own site.
* **Amazon SES**, our email provider, delivers the alert and confirmation emails BaltoroTech sends to the address you entered.
* **Browser push services** (such as Google, Mozilla or Apple, depending on your browser) deliver browser alerts, only if you turn push alerts on.

Your email address is used for security alerts about this site. It gets our newsletter (security news, tips and occasional offers, matched to your site) only if you also tick "Also send me the newsletter" and your address is confirmed (with the 6-digit code or a confirmation link); every newsletter has an unsubscribe link. Your email address is confirmed with a 6-digit code sent from your own site (or, if that doesn't arrive, through BaltoroTech). Disconnect on Baltoro Security > Settings > Connection asks BaltoroTech to delete your site's details and stops every request. Define `SWPH_DISABLE_CONNECT` as true in wp-config.php to remove Connect altogether. [Privacy policy](https://baltorotech.com/privacy/) and [terms](https://baltorotech.com/terms/).

= Does it contact any outside service? =

Only if you ask it to. If you connect your site (see "What does Connect share?"), it sends its details to connect.baltorotech.com when you press Allow & Continue and then once a week. The core file check asks api.wordpress.org, the service WordPress itself uses for updates, for the official file checksums. It sends your WordPress version and language (and, like every request WordPress makes, your site address in the user agent), and runs only when you press the button or turn on the daily check. The Check for updates link on the Plugins screen runs WordPress's own plugin update check when you press it. It downloads signed firewall rules and malware signatures from rules.baltorotech.com only if your site is connected and you tick Rule updates on Baltoro Security > Firewall, and the list of known plugin and theme flaws only if you turn on alerts on Baltoro Security > Vulnerabilities. The built-in firewall rules and malware signatures work without either. It also sends a support request to BaltoroTech when you press Send on Baltoro Security > Get help (see below). If you turn on browser alerts, urgent alerts go encrypted to your browser maker's push service (see below). If you turn on the CAPTCHA, the forms you choose use Cloudflare Turnstile (see below). Two-factor QR codes are drawn in your browser. The plugin sends emails from your own site: login codes, your new login address if you set one, notices to the site owner when an account is waiting for approval, an email to the site owner when a scheduled malware scan finds something new, and, if your site is connected, the security alerts you choose. Alert emails go through BaltoroTech only when your own site's email fails or did not deliver the confirmation code (see "Can I get security alerts by email?").

= Can I get security alerts by email? =

Yes, once your site is connected and you confirm your email address with the 6-digit code. On Baltoro Security > Email & push alerts choose any of: urgent alerts at once (malware found, a new admin waiting for approval, a protection switched off, this plugin deactivated; at most one of each kind an hour), a daily summary of attacks blocked and login lockouts (only on days when something happened), and a weekly security report with your score, attacks blocked, the malware scan and the next thing to fix. Emails are sent by your site's own email first. Only if that fails, and your address was also confirmed through BaltoroTech, they go through BaltoroTech's email service (Amazon SES), which receives just the kind of alert and its numbers, never names, other addresses or IP addresses. At most 20 alert emails a day.

= Can I get alerts in my browser or on my phone? =

Yes. On Baltoro Security > Email & push alerts, press "Turn on browser alerts on this browser" and allow notifications. You then get a notification when malware is found, a new admin is waiting for approval, a protection is switched off, this plugin is deactivated or the firewall sees an attack, at most one of each kind an hour. It needs your dashboard on HTTPS. Push goes from your site straight to your browser maker's push service (Google, Mozilla, Apple or Microsoft), encrypted so only your browser can read it, and only after you turn it on. Nothing goes to BaltoroTech. Remove a browser from the same page at any time.

= How do I get help? =

Go to Baltoro Security > Get help and describe the problem. The page shows exactly what will be included, and you can untick any part. Then choose: press Send privately to send it to BaltoroTech, who reply by email, or press Copy report and open the forum to ask in public on the WordPress.org support forum. The copied report leaves out your name and email.

= Is there a Pro version? =

Yes, an optional add-on for people who want alerts, a longer history and extra protections. The free plugin never gets locked or time-limited. The Pro page under Security lists what it adds; the plugin shows one small Pro line in its dashboard widget after two weeks, which you can hide for good. [See Pro](https://baltorotech.com/plugins/baltoro-secure-my-site-pro/)

== Privacy ==

The plugin stores, on your own site: hashed IP addresses and account IDs for counting failed logins (deleted after their time window), a browser cookie that marks devices you have logged in from, each user's two-factor settings, whether an account's password was found in a data breach and when it was checked (if you turn that check on), the last 100 requests the firewall blocked (time, IP address, path and rule, never the request's content), for the dashboard widget a count per day of blocks by rule and by IP address (at most 20 addresses a day, kept for 7 days) and of login lockouts, the activity log (time, event, account, IP address and what changed, with old and new titles of posts, names of files, categories and menus, and the values of WordPress settings such as the site's address, whether people can register, the role they get and the site title, never passwords or the text of posts and comments) for 30 days, or longer with Pro, and the last malware scan's findings (in files: file path, signature, matched line and a short excerpt; in the database: table, row number, name of the setting or field, signature and a short excerpt, but no excerpt where the name suggests a password or key). It sends no data anywhere else, except the WordPress version, language and site address sent to WordPress.org when you run the core file check, WordPress's own plugin update check when you press Check for updates, five characters of a password hash if you turn on the leaked password check, a support request when you send one, browser alerts you turn on, the CAPTCHA's one-time answer sent to Cloudflare if you turn the CAPTCHA on, and, only if you press Allow & Continue on the Connect screen, the site details listed under "What does Connect share?" (see External services). For browser alerts it stores, per admin, the push address and keys of each browser you turned them on in.

Connect is opt-in. Nothing is sent before you press Allow & Continue, and Skip is final. When connected, the site keeps its BaltoroTech site key and the name and email you entered in its own database. The plugin adds a suggested paragraph to Settings > Privacy listing every field it sends and every service it uses.

== External services ==

This plugin connects to these services only when you take the action described.

**WordPress.org checksums API** (api.wordpress.org). Used by the core file check, when you press its button or turn on the daily check. Sends your WordPress version and language; WordPress adds your site address to the user agent. [Terms](https://wordpress.org/about/privacy/)

**Cloudflare Turnstile** (challenges.cloudflare.com). Used only after you save your own Turnstile keys on Baltoro Security > Settings: on that page while you test the keys and, once the CAPTCHA is on, on the forms you chose (log in, register, lost password, comments). The visitor's browser loads Cloudflare's script, so Cloudflare sees their IP address, browser details and the page's address. When the form is sent, your site sends Cloudflare your secret key and the one-time answer from the browser, never the username, password, email, comment or your site address. Turn the CAPTCHA off or remove the keys to stop it. [Terms](https://www.cloudflare.com/terms/) and [Turnstile privacy policy](https://www.cloudflare.com/turnstile-privacy-policy/).

**WordPress.org plugin update check** (api.wordpress.org). WordPress itself does this about twice a day. Pressing Check for updates in the plugin's row on the Plugins screen runs the same check at once, and sends what WordPress always sends: details of your installed plugins (including versions and which are active), installed translations, your languages, and your WordPress version and site address in the user agent. Other plugins that bring their own updater may check for their updates at the same time. [Terms](https://wordpress.org/about/privacy/)

**Have I Been Pwned: Pwned Passwords** (api.pwnedpasswords.com, run on Cloudflare). Used only when you turn on "Refuse passwords that have leaked in a data breach" on Baltoro Security > Hardening, on the dashboard or during setup. When someone chooses a password, and when a person who can edit the site logs in (usually once every 30 days for the same password), the site sends the first 5 characters of the password's SHA-1 hash and compares the answer on your own server. The password, the full hash, the username and your site address are never sent; the service sees your server's IP address. Untick the box to stop it. [Privacy policy](https://haveibeenpwned.com/privacy) and [terms](https://haveibeenpwned.com/TermsOfUse).

**BaltoroTech rule updates** (rules.baltorotech.com, run on Cloudflare). Used only when your site is connected (see BaltoroTech Connect) and you tick Rule updates on Baltoro Security > Firewall: the site then downloads one signed rules file twice a day, and when you press Check for new rules now. Each request carries the site ID and a signature made with your site's key, so BaltoroTech knows which connected site asked; no other details are sent, and the plugin replaces WordPress's usual user agent, so not your site address. Like any download, Cloudflare sees the site's IP address. Untick the box to stop it; downloaded rules stop running at once. If you disconnect, rules already downloaded keep working until the file's expiry date. [Privacy policy](https://baltorotech.com/privacy/) and [terms](https://baltorotech.com/terms/).

**BaltoroTech list of known flaws** (rules.baltorotech.com, run on Cloudflare). Used only when your site is connected and you turn on alerts on Baltoro Security > Vulnerabilities: the site then downloads one signed list, the same for every site, once a day, a few minutes after you install a plugin or theme, and when you press Check now. The comparison with your plugins and themes happens on your site. Each request carries the site ID and a signature, as for rule updates, and does not say which plugins you have. Turn alerts off on the same page to stop it and delete the downloaded entries. [Privacy policy](https://baltorotech.com/privacy/) and [terms](https://baltorotech.com/terms/).

**BaltoroTech Connect** (connect.baltorotech.com, run on Cloudflare). Used only after you press Allow & Continue on the Connect screen. Sends your name and email as entered, the site address and title, WordPress, PHP and plugin versions, whether Pro is active, site language, multisite, web server type, security score, which protections are on, and (unless switched off) installed plugins and themes with versions. Sent again once a week, with a short note when the plugin is deactivated, reactivated or deleted. Requests carry the site's key and the plugin's own user agent. BaltoroTech sends alert and confirmation emails through **Amazon SES**; push alerts, if you turn them on, go through your browser's push service. Disconnect on Baltoro Security > Settings deletes your details. [Privacy policy](https://baltorotech.com/privacy/) and [terms](https://baltorotech.com/terms/).

**BaltoroTech support** (support.baltorotech.com, run on Cloudflare). Used only when you press Send privately on Baltoro Security > Get help and have ticked the consent box. Sends your message, the name and email you entered, and the site details you left ticked on that page: site address; WordPress, PHP, database and web server versions and settings; which protections are on; your security score and the names of checks not passing; active plugins and theme with versions; and recent debug-log lines that mention this plugin. Passwords, keys, wp-config.php values, your custom login address, IP lists and other users are never included. We use it only to answer you, keep it for 90 days, and do not store your IP address. Nothing is ever sent in the background. Define `SWPH_DISABLE_SUPPORT` as true in wp-config.php to remove the page. [Privacy policy](https://baltorotech.com/privacy/) and [terms](https://baltorotech.com/terms/).

**Browser push services** (Google Firebase Cloud Messaging, Mozilla Push Service, Apple Push Notification service, Windows Push Notification Services). Used only after an admin presses "Turn on browser alerts on this browser" on Baltoro Security > Email & push alerts. When an urgent security event happens, your site sends a short alert, encrypted so only that browser can read it, to the push service of the browser maker you chose; nothing goes to BaltoroTech. The push service sees your site's IP address and the browser's push address. Remove the browser on the same page to stop it. [Google](https://policies.google.com/privacy), [Mozilla](https://www.mozilla.org/privacy/firefox/), [Apple](https://www.apple.com/legal/privacy/), [Microsoft](https://privacy.microsoft.com/privacystatement).

== Credits ==

* QR codes are drawn with qrcode-generator by Kazuhiko Arase, MIT license.
* Some downloaded malware signatures are converted from [signature-base](https://github.com/Neo23x0/signature-base) by Florian Roth, Arnim Rupp and others, Detection Rule License 1.1, and [Linux Malware Detect](https://github.com/rfxn/linux-malware-detect) by R-fx Networks, GPL 2.0, [ClamAV](https://www.clamav.net/) by Cisco Talos, GPL 2.0, and [YARAify](https://yaraify.abuse.ch/) by its members, [CC0](https://creativecommons.org/publicdomain/zero/1.0/) and [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Each finding names its author.
* The list of known flaws is made from the public [CVE List](https://www.cve.org), copyright The MITRE Corporation. CVE is a registered trademark of The MITRE Corporation. License: assets/cve-license.txt.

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

= Unreleased =
* Improved: with generic login errors on, the lost-password form no longer says whether an account exists for the username or email entered.

= 1.3.2 =
* New: the malware scan also checks the database: posts, settings, widgets, custom fields, comments, scheduled tasks and code snippets. It finds fake CAPTCHA scripts, hidden loaders and PHP backdoors. It only reads, and never changes or deletes anything.
* New: the activity log also records changes to posts, pages, categories, media, comments, menus, widgets and WordPress settings, never the text of a post or comment.
* New: the activity log also records application passwords, plugin and theme files edited in WordPress, changes to roles and site settings, held accounts, malware scans and exports, and marks any setting that weakens a protection.
* Improved: the firewall recognises more attacks on your site's database, and is less likely to block an ordinary form message.
* Fixed: a personal data export no longer includes the IP address of an administrator who changed the account, or of someone who failed to log in to it.

= 1.3.1 =
* Fixed: the Activate button shown right after installing the plugin now works. Before, it said "The plugin does not have a valid header", and the plugin had to be activated from the Plugins screen.
* New: activity log. See who logged in and which accounts, roles, plugins, themes and security settings changed in the last 30 days, with filters and CSV export.
* New: for web hosts, `wp baltoro setup` sets up a site from WP-CLI, tests it before and after, and can be undone.
* New: the malware scan can use many more downloaded signatures, made from open sources and credited to their authors, on connected sites with rule updates turned on.
* Fixed: closing the REST API to visitors no longer blocks payment confirmations from PayPal and WooPayments.
* Fixed: the hidden REST API user list now stays hidden for every form of its address.
* Fixed: the malware scan no longer flags some honest plugins, such as when a comment only mentions a risky call.
* Fixed: rule updates no longer say the file is older when there is simply nothing new, and new rules arrive on time.

= 1.3.0 =
* New: an optional CAPTCHA on your login, registration, network sign-up, lost-password and comment forms, using Cloudflare Turnstile with your own free keys. Opt-in: nothing is loaded from or sent to Cloudflare until you save keys and pass a test on Baltoro Security > Settings. The browser that last logged in to an account and your "Never lock out" addresses are never challenged. If your site's server can't reach Cloudflare to check an answer, the visitor is let through rather than locked out.
* New: a warning when an installed plugin or theme has a publicly known security flaw. Off by default and for connected sites only; it downloads a signed list once a day and compares versions on your site, without sending which plugins you run. On a network, only super admins see it.
* New: every security check that needs work now names the problem instead of staying quiet, on the dashboard, the widget and the support report. More checks can be fixed in one click — open file permissions, an exposed wp-config.php, and the sign-up role — each with a test and an Undo.
* Changed: the dashboard widget now leads with what the firewall blocked in the last 7 days — a daily chart, the most common attacks and the most-blocked addresses — with your to-do list and security score beside it.

= 1.2.1 =
* New: the firewall now reads the whole request — the address, the full body, JSON and uploaded files — and blocks more attacks: WordPress-specific tricks like privilege escalation through roles or user meta and serialized PHP object injection, and dangerous or disguised file uploads. Riskier new rules only watch for their first 7 days on each site before they block. Very large syncs from outside services can trip the request-size limit; add the source to the firewall allow list if that happens.
* New: new installs start with the firewall on. Sites that update keep their setting, and can turn it on with one button in the "what's new" notice, on the dashboard or on the Firewall page.
* New: when blocking is turned on, the plugin opens your home page, login page and REST API as a visitor would. If the firewall blocks one, or the test can't run, it switches to watch-only and says why.
* New: refuse passwords that have leaked in a known data breach, when they are chosen and at login from a new device. Off until you turn it on under Hardening; it uses Have I Been Pwned, and the password never leaves your site. Turning it on can lower your score by a few points until any exposed passwords are changed.
* New: the malware scan now catches more web shells, hidden admin accounts and secret login links, settings-file tricks in .htaccess and .user.ini, and scans wp-content/upgrade where WordPress unpacks updates. Existing sites turn the new check on from the security score, so your score can dip until you do.
* New: the dashboard widget shows the installed version, with an update link when a newer one is out.
* New: a Check for updates link in the plugin's row on the Plugins screen looks for a new version right away and lets you install it. The plugin stays switched on while it updates.
* New: a "Baltoro 2FA" column in the Users list shows administrators who logs in with an authenticator app, email codes or neither.
* Fix: the two-factor section on the profile page names this plugin, and says so when Wordfence's separate two-factor login is on the same page.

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
