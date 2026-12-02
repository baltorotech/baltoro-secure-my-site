# Contributing

Thanks for helping make WordPress sites safer. Bug reports, fixes and ideas
are all welcome.

## Before you start

- **Security issues:** don't open a public issue. Follow [SECURITY.md](SECURITY.md).
- **Bugs:** open an issue with the bug template. Include your WordPress and PHP
  versions, other security plugins you run, and steps to reproduce.
- **Features:** open an issue first so we can agree on the approach before you
  write code.

## Pull requests

- One issue per pull request. Link it with `Closes #n` in the description.
- Follow the [WordPress Coding Standards](https://developer.wordpress.org/coding-standards/).
  `composer lint` must pass.
- Keep PHP 7.4 to 8.5 and WordPress 6.5+ working. Don't use syntax or functions
  newer than PHP 7.4.
- Add or update tests. `composer test` must pass.
- Every hardening switch must be reversible and fail safe: if a write or check
  fails, the site keeps working.
- If users will notice the change, add a line to `readme.txt`.
- Changes to login, users, roles, 2FA, the approval flow, the firewall, file
  writes or outside requests get an extra security review before they merge.

## WordPress.org rules

The free plugin follows the
[WordPress.org plugin guidelines](https://developer.wordpress.org/plugins/wordpress-org/detailed-plugin-guidelines/):
no locked or expiring features, no remote code, and opt-in consent for any
outside service.

## License

By contributing, you agree that your contributions are licensed under
GPL-2.0-or-later, the same license as the plugin.
