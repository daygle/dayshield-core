# Security Policy

## Supported versions

Only the latest release and the current `main` branch get security fixes. Please
update before reporting, in case the problem is already fixed.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a security
problem.**

Report it privately through GitHub instead:
[Report a vulnerability](https://github.com/daygle/dayshield-core/security/advisories/new).
Only the maintainer and the people added to the report can see it.

Please include:

- What an attacker could do, and what access they would need first
- The version or commit you tested
- Steps to reproduce it, or a small proof of concept
- The API endpoint or feature affected, and whether it is reachable from the WAN or only the LAN

Leave out real passwords, keys, tokens and personal data.

This is a small project, so there is no guaranteed response time. Please allow
time for a fix before sharing details publicly.

## Scope

Reports about the management API are welcome, such as sign-in and sessions, backup
and restore, firewall and DNS settings, and system updates. Problems in the web
interface belong in [dayshield-ui](https://github.com/daygle/dayshield-ui).
