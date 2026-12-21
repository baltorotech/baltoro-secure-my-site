# What Baltoro Secure My Site protects

This plugin is open source, so anyone can read exactly what it does. This page
lists the same thing in plain words, so site owners know too. It covers
version 1.2.0, and grows as new protections ship.

## Login protection

1. **Limits failed logins by IP address.** After 5 failed logins in 15 minutes, that address is locked out for 15 minutes.
2. **Lockouts get longer on repeat.** Each new lockout for the same address is twice as long as the last, up to one day.
3. **Handles IPv6 by network.** An attacker can't dodge the limit by switching between the many addresses one IPv6 connection gives them.
4. **Locks an account under attack from many places.** After 20 failed logins for one account in 15 minutes, from anywhere, that account is locked.
5. **Never locks you out on your own browser.** Browsers you've logged in with before skip the account lock, so an attacker can't use it to keep you out.
6. **Treats common names as extra suspicious.** Tries at names like "admin", "root" or "test" count three times.
7. **Blocks easy-to-guess usernames.** Nobody can create an account called "admin", "administrator", "root", "webmaster" or "wpadmin".
8. **Covers every login path.** The limits apply to the login form, XML-RPC, the REST API with application passwords, and WooCommerce.
9. **Gives nothing away.** One generic message for any wrong username or password, so attackers can't tell which usernames exist.
10. **Takes the same time either way.** A login for a username that doesn't exist takes as long as a real check, so timing doesn't reveal it either.
11. **Works behind Cloudflare or a load balancer.** Once you list your proxy, the plugin sees each visitor's real address and can't be fooled by a faked one.
12. **Allow list for your own addresses.** Addresses or ranges you list are never locked out.

## Two-factor login

13. **Authenticator apps.** Works with Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden and others.
14. **The secret stays on your site.** The setup QR code is drawn in your browser, not by an outside service.
15. **Codes by email.** For people without an app. Each code expires after 10 minutes, allows 5 tries, and can be re-sent once a minute.
16. **Backup codes.** 10 one-time codes for a lost phone, stored scrambled so they can't be read from the database.
17. **Required for administrators.** On by default, with a 7-day grace period to set up. After that, admins without an app get an email code at every login. Other users can turn it on for themselves on their profile.
18. **Wrong codes count as failed logins.** The lockout rules apply to code guessing as well.
19. **The code step can't be skipped.** You're not logged in until the code is right, and the code page expires after 10 minutes and 5 tries.
20. **No password-only side doors.** XML-RPC and the REST API refuse a password alone for accounts with two-factor. Application passwords keep working.
21. **Safe to change.** Turning off your own app needs a current code. Admins can reset two-factor for a user who lost their phone.

## Owner approval for new admins

22. **New powers wait for you.** Once approvals are on, any new account or role change with more than subscriber powers gets nothing until you, the site owner, approve it with your authenticator app.
23. **Catches every route.** The Users screen, other plugins, the REST API, XML-RPC, and accounts written straight into the database.
24. **Approvals can't be faked.** Each one is signed with a secret key kept in wp-config.php, so editing the database can't create one.
25. **Changes need approving again.** A later role change, or a password or email changed straight in the database, sends the account back for approval.
26. **Watches role edits.** If a plugin adds powers to a role, its members keep their old powers and the new ones wait for you.
27. **A stolen admin session can't take over.** Only you can switch this plugin off or change your own account.
28. **Encrypted secrets.** Once approvals are on, authenticator secrets are encrypted with the same key.
29. **Keeps running if files are tampered with.** A small must-use plugin enforces approvals even if this plugin's own files are changed or removed.
30. **Open registration can't hand out admin roles.** Once approvals are on, new sign-ups always start as subscribers.
31. **You hear about it.** You get an email when something is waiting. The email only links to the Approvals page; it can't approve anything on its own.

## Safety nets

32. **Every change can be undone.** Turning a protection off puts things back as they were.
33. **Careful with your files.** Every change to wp-config.php or .htaccess sits in a clearly marked block. The plugin checks your site still loads afterwards, and undoes the change if it doesn't.
34. **Recovery switch.** If you're locked out, add `define( 'SWPH_RECOVERY_MODE', true );` to wp-config.php to pause lockouts, two-factor, approvals, the firewall, the hardening switches and the custom login address, then remove it once you're back in.
35. **No account needed, nothing sent unless you choose.** Every protection runs on your own site. Outside requests happen only when you turn them on: the core file check (asks WordPress.org for the official checksums), connecting your site for email alerts and rule updates, browser alerts, and sending a support request. The readme lists exactly what each one sends.

## Security score and setup

36. **A security score out of 100.** The Security dashboard checks your site and explains each result in plain words.
37. **One-click fixes.** A Fix button next to anything the plugin can fix, and clear steps for anything it can't.
38. **One-step setup.** After activation, a setup screen ticks the safe settings for you. Nothing changes on its own after an update; you choose what to turn on.
39. **Score on your WordPress dashboard.** A widget shows your score, the three most important things left to do and when the site was last checked, with a Recheck now button. Only people who manage the plugin see it.
40. **Keeps itself up to date, if you want.** An unticked option uses WordPress's own auto-update switch for this plugin, and a score check lists other plugins that don't update themselves.

## Closing common holes

41. **XML-RPC limited or off.** Limit it (no multicall, method lists or pingbacks, so Jetpack and the WordPress app keep working) or turn it off completely.
42. **The REST API hides your user list.** Visitors can't list usernames through the REST API. You can also close the whole REST API to visitors.
43. **Author scans blocked.** `?author=` scans, author sitemaps and author names in embeds no longer reveal usernames.
44. **Pingbacks and trackbacks off.** Stops them being used for spam and attacks on other sites.
45. **File editor off.** Nobody can edit theme or plugin code from the dashboard.
46. **PHP errors hidden from visitors.** Error messages can't reveal file paths or code.
47. **HTTPS for logins and the admin area.** On sites with HTTPS, passwords and admin pages always go over an encrypted connection.
48. **Sign-up settings locked.** A plugin bug can't open registration or make new accounts administrators.
49. **Application passwords by role.** Allow them only for the roles you choose, or turn them off.
50. **Optional custom login address.** Off by default, and labelled as obscurity, so it adds no points to your score. Forgot it? A wp-config.php switch turns it off.

## Security headers

Each header has its own switch.

51. **nosniff.** Browsers won't guess file types, so an uploaded file can't run as a script.
52. **Referrer-Policy.** Other sites don't see the full address of the page a visitor came from.
53. **Clickjacking protection.** Other sites can't show your pages in a hidden frame.
54. **No X-Powered-By.** The server doesn't announce its PHP version.
55. **HSTS on HTTPS sites.** Browsers always use HTTPS for your site, for one year.

## Server rules (.htaccess)

56. **No PHP in uploads.** PHP files in the uploads folder can't run.
57. **wp-includes is closed.** Its PHP files can't be opened directly.
58. **Sensitive files protected.** wp-config.php, .htaccess, readme.html, license.txt and install.php can't be read from the web.
59. **No folder listings.** Visitors can't browse your folders.
60. **Leftover files blocked.** Backups, logs, database dumps, .git and .env files can't be downloaded.
61. **Checked and rolled back.** The rules go in one marked block, and the plugin checks your site still loads after each change, putting the old file back if it doesn't. Switching the plugin off takes the rules out; switching it back on restores them.
62. **nginx too.** On nginx, the plugin shows rules you can give your host.

## Signs of tampering

63. **Hidden administrators found.** Admin accounts hidden from the Users screen, a common sign of a hacked site, are flagged.
64. **Must-use plugins and drop-ins watched.** After you review them, any new or changed file is flagged.
65. **Core files checked.** WordPress core files are compared with the official checksums from WordPress.org, when you press the button or daily if you turn that on.
66. **File permissions checked.** wp-config.php and your folders are checked for permissions that are too open.
67. **Unused code pointed out.** Inactive plugins and themes are listed, so you can remove what you don't use.

## Firewall

68. **Blocks attacks before WordPress acts on them.** SQL injection, cross-site scripting, path traversal, PHP code injection, Log4Shell and Shellshock probes, known attack tools, and probes for config and backup files. 15 built-in rules that need no outside service.
69. **Never gets in your way.** Administrators are never checked, and editors are never blocked for writing about code: only visitors and accounts that can't write posts are checked. Password fields are never read.
70. **Watch-only mode.** See what would be blocked before you turn blocking on.
71. **Every rule has its own off switch.** Each blocked request is listed with a button to turn its rule off. The matched text is never stored.
72. **Extended protection.** One switch makes PHP run the firewall before WordPress starts, so it also guards PHP files that never load WordPress. Switching it off, or deactivating the plugin, takes it out again.
73. **Optional signed rule updates.** Connected sites can tick one box to get new rules for specific plugin and theme flaws, signed by BaltoroTech. A new rule only watches for its first 7 days unless its flaw is being attacked.

## Malware scan

74. **Finds backdoors and web shells.** Reads your plugins, themes, uploads and the PHP files in your site's main folder, looking for backdoors, web shells, obfuscated code, PHP hidden in uploads or images, and injected scripts.
75. **Never changes your files.** It runs on your own server a few seconds at a time, so it works on cheap shared hosting, and it never changes or deletes anything.
76. **Tells you what to do.** Each suspicious file is listed with the line that matched and the next step. Mark a file as safe and it stays quiet until its content changes.
77. **Scheduled scans.** Scan with a button, or every week or every day. A scheduled scan emails the site owner when it finds something new.

## Alerts

78. **Browser alerts.** Turn them on per browser to get a notification when malware is found, a new admin waits for approval, a protection is switched off, the plugin is deactivated or an attack is under way. They go from your site straight to your browser maker's push service, encrypted; nothing goes to BaltoroTech.
79. **Email alerts, opt-in.** Connect your site (free) and confirm your address to choose urgent alerts, a daily summary and a weekly security report. Skip it and every protection works the same.

## Not covered yet

- Owner approvals don't work on multisite networks yet.
- Logins that never reach WordPress's own password check, such as Jetpack SSO or other single sign-on services, aren't limited by login protection. The outside service checks those.

Found a gap? Please report security problems privately, as described in
[SECURITY.md](SECURITY.md).
