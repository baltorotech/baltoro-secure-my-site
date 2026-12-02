# What Baltoro Secure My Site protects

This plugin is open source, so anyone can read exactly what it does. This page
lists the same thing in plain words, so site owners know too. It covers
version 1.0.0, and grows as new protections ship.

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
17. **Required for administrators.** On by default, with a 7-day grace period to set up. After that, admins without an app get an email code at every login. You can require it for other roles too.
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
33. **Careful with wp-config.php.** The plugin backs the file up, checks every change, and leaves the site working if a write fails.
34. **Recovery switch.** If you're locked out, add `define( 'SWPH_RECOVERY_MODE', true );` to wp-config.php to pause lockouts and two-factor, then remove it once you're back in.
35. **No account, no cloud, no tracking.** Everything runs on your own site.

## Not covered yet

- Owner approvals don't work on multisite networks yet.
- Logins that never reach WordPress's own password check, such as Jetpack SSO or other single sign-on services, aren't limited by login protection. The outside service checks those.

Found a gap? Please report security problems privately, as described in
[SECURITY.md](SECURITY.md).
