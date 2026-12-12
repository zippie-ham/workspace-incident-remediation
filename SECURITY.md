# Security policy

## Reporting a problem
Please do not open a public issue for a security problem. Use **Security → Report a vulnerability**
on this repository's GitHub page, which sends a private report to the maintainers.

Include what you found, how to reproduce it with demo or test data, and what an attacker could do with it.
Never include real student or staff data, case Sheets, audit logs, or API keys.

## How the tool protects data
- Runs as the signed-in admin ("Execute as: User accessing the web app"); it stores no credentials.
- Only staff listed in the `ALLOWED_ANALYSTS` Script Property can use it. Without that setting it refuses everyone.
- Account changes need the account email retyped, and are limited to the open case's account or to the
  phishing case's "users who interacted" list.
- Temporary passwords are shown once and never saved.
- Values placed into GAM commands are checked against strict character rules, so attacker-written text
  (an event title, a subject) cannot add commands to your shell.
- IP lookup is off until a district adds its own `PROXYCHECK_KEY`. Only IP addresses are sent, private
  addresses are never sent, and outside requests are limited to `https://proxycheck.io/` by the manifest.

## Keeping your copy safe
- Keep API keys in Script Properties only. Never put a key in `Code.gs`, `Index.html` or a commit.
- Restrict who can edit your Apps Script project; editors can change what the tool does.
- Case Sheets can hold FERPA-protected records. Share them only with staff who need them and follow your
  district's retention rules.
