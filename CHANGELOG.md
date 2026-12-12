# Changelog

## v1.0.0 (2026-12-11)
First public release (build 2026-12-11h).

- Compromised account workflow: login, user, OAuth, Drive, Gmail, Calendar, Chat and Takeout audit logs;
  revoke sessions, reset password, suspend and unsuspend; app passwords, 2-Step Verification and OAuth tokens;
  GAM command builder with safety checks; sensitive data review.
- Phishing email workflow: domain-wide Gmail and Calendar log search by Message-ID or sender and subject;
  recipients and interaction table; users who interacted with revoke and reset; one-click escalation to a
  linked compromise case; GAM commands for message, calendar and Drive clean-up; sender and takedown steps.
- IP lookup (optional): VPN, proxy, TOR, hosting and outside-home-state flags through proxycheck.io.
- Case record in a confidential Google Sheet per case; in-app user guide; demo mode.
- Diagnostics page (`?diag=1`) that confirms the files were pasted intact and names damaged lines.
