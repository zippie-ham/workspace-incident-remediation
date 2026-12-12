# Workspace Incident Remediation

An Apps Script web app that you can embed in Google Sites. It has two workflows, chosen with the
buttons in the header:

- **Compromised account**: the **Google Workspace User Compromise Remediation** guide (updated 09/03/2026)
  and its decision flowchart.
- **Phishing email**: the **Google Workspace Phishing Remediation** guide (updated 09/04/2026)
  and its decision flowchart. See [Phishing email workflow](#phishing-email-workflow).

Each workflow keeps its own open case, so a phishing case and a compromise case can be open at the same time.

Built for K-12 IT and security staff who use Google Workspace and [GAM](https://github.com/GAM-team/GAM).
Not affiliated with or endorsed by Google.

| Phishing: recipients and interaction | Phishing: users who interacted |
|---|---|
| ![Determine scope screen](docs/screenshots/phishing-scope.png) | ![Users who interacted screen](docs/screenshots/phishing-users.png) |

| Compromised account: detection | Compromised account: account secured? |
|---|---|
| ![Detection screen](docs/screenshots/compromise-detection.png) | ![Account secured screen](docs/screenshots/compromise-secure.png) |

Screenshots use the built-in demo mode with sample data only.

## Files

| File | What it is |
|---|---|
| `Code.gs` | Server code (Apps Script) |
| `Index.html` | The web page (HTML file named **Index** in Apps Script) |
| `appsscript.json` | Apps Script manifest: advanced services, permissions, allowed outside address |
| `docs/User-Guide.docx` | Staff user guide (Word; can be imported to Google Docs) |

**Try it without Google:** download `Index.html` and open it in a browser. It runs in demo mode with sample data and makes no changes.

## What it does

| Flowchart step | Live from Google Workspace (in the tool) | Through GAM (the tool builds the command) |
|---|---|---|
| Detection | Login audit events; flags case IPs; add attacker IPs | |
| Account secured? | Account status (2SV, suspended, last sign-in); **revoke sessions**, **reset password**, **suspend** | |
| New MFA registrations? | User-accounts audit events; list and delete app passwords; turn off 2SV | |
| New email rules? | | Show and delete forwards, filters, and delegates |
| Drive items created/accessed? | Drive audit events | Get, delete, or purge files; take ownership of a script or site; links to the script and site editors |
| Phishing emails sent? / Gmail items accessed? | Gmail audit events, if your edition offers them through the API | Export and delete messages by Message-ID |
| New OAuth permissions? | Token audit events; **current tokens and scopes**; **revoke a token** | Show and delete tokens |
| Calendar events? / Invites emailed? | Calendar audit events | Print and delete events |
| Chat interactions? | Chat audit events | Show and delete chat messages |
| Takeout initiated? | Takeout audit events | |
| Sensitive data review and Review & learn | Case record, text summary, unsuspend | |

Each **“Sensitive data? Yes”** answer turns on the *Sensitive data review* step, as in the flowchart.

**Why some steps use GAM:** Gmail settings, mailbox messages, Drive files, calendars, and Chat
messages belong to the user. To change them the tool would have to act as the user, which needs a
service account with domain-wide delegation. Instead, the tool builds the GAM command with the
IDs already filled in. You run that command on your GAM workstation. Before a value goes into a
command, the tool checks that it contains only safe characters. That stops attacker-written text,
such as an event title, from slipping extra commands into your shell.

## Phishing email workflow

| Flowchart step | Live from Google Workspace (in the tool) | Through GAM or the Admin console |
|---|---|---|
| Detection | Decision questions and checklist | Message headers from Gmail "Show original" |
| Determine scope | **Domain-wide Gmail log search** for the Message-ID (or sender and subject); recipients table with delivered, opened, clicked, attachment and reply counts | |
| Remediate the email | | Export the message (.eml); delete it from one inbox, then all inboxes |
| Calendar invitation? | Domain-wide Calendar log search (event title contains the subject, or organizer is the sender) | Print events to a Sheet; delete by event ID or title |
| Drive share notification? | | `gam user … info drivefile` per user (look for `viewedByMe`); Vault for the file ID; notice for users |
| Users who interacted | Sign-in log per user; **revoke sessions** and **reset password** (users on the list only); **Open compromise case** | Device and Access Evaluation logs in the Admin console |
| Communicate & block sender | Notice for the sender's IT staff; 7-day rule end date | Gmail compliance rules (quarantine) in the Admin console |
| Site takedown | Google Safe Browsing report link | Hosting provider takedown requests |
| Learn something | Case record, text summary | |

**How the search works:** the Reports API has no "find this message" call, so the tool reads the domain's
Gmail (or Calendar) audit log for the case window (user key `all`), up to 20,000 events or about 4 minutes, and keeps
the events that match. Keep the window short (the hours around delivery). If it stops early, it says so; shorten the
window or use the Admin console's Security investigation tool.

**Interaction counts are a reading aid.** They are sorted from Google's event names (names containing click,
attachment/download, reply/forward, open/view, delivery). Check "all parameters" before acting on a count.

**Escalation:** "Unauthorized access? Yes" in the flowchart moves to the compromise workflow. **Open compromise case**
fills in the user, window and suspicious IPs and records the link in both case logs. Close any open compromise case first.

The phishing case Sheet is named `Phishing remediation PHISH-… (CONFIDENTIAL)` and adds a **Users who interacted** tab.

## Case record (documentation and FERPA)
Each case creates one Google Sheet in the analyst's Drive named `Compromise remediation CASE-… (CONFIDENTIAL)`.
The account email is stored inside the Sheet, not in the file name. The Sheet has these tabs:
Summary, Action log, Evidence, Decisions, Notes. Every action, every copied GAM command, and
every checklist change is recorded with a time and the analyst's name. **Temporary passwords are never recorded.**
Audit data can contain student education records. Keep the Sheet restricted, and keep it and
dispose of it according to board policy and your records retention schedule.

## Security model
- **Execute as: User accessing the web app.** Every API call uses the analyst's own admin
  privileges, and the app holds no stored credentials. A user without the needed admin role gets
  "not authorized" from Google.
- **Analyst list (fails closed).** Only emails in the Script Property `ALLOWED_ANALYSTS` can use the tool.
- Changes are allowed only on the account in the open compromise case, or on users listed under
  "Users who interacted" in the open phishing case. Each one requires retyping the account email.

## Setup (about 15 minutes)
1. Go to <https://script.google.com>, create a **New project**, and name it *Incident Remediation*.
   (Updating an existing project? Replace `Code.gs` and `Index` only; the manifest has not changed.)
2. **Project Settings → Show "appsscript.json" manifest file in editor**. Replace the manifest with this folder's `appsscript.json`.
3. Replace `Code.gs` with this folder's `Code.gs`. Add an HTML file named **`Index`** and paste in `Index.html`.
4. **Project Settings → Script Properties**. Add:
   - `ALLOWED_ANALYSTS`: for example, `tech1@yourdistrict.org,tech2@yourdistrict.org`
   - `ALLOWED_DOMAINS` (recommended): for example, `yourdistrict.org,students.yourdistrict.org`
   - `GUIDE_URL` (optional): link to the Google Doc copy of the user guide. Adds an "Open the full guide" button to the in-app User guide.
5. The manifest already turns on the Admin SDK advanced services (`AdminDirectory`, `AdminReports`).
   If you are asked to, turn on the **Admin SDK API** in the project's Google Cloud project.
6. **Deploy → New deployment → Web app**. Set *Execute as: User accessing the web app* and
   *Who has access: Anyone within [your domain]*. Copy the `/exec` URL.
7. **Open the `/exec` URL directly once** and approve the permissions. Approval can fail inside a Sites embed.
8. In Google Sites, choose **Insert → Embed → By URL**, paste the `/exec` URL, and resize the frame to full width.
   Share the Site page with IT security staff only.
9. Before a real incident, test with a test account in a test OU.

**Admin roles needed:** user management (read, update, sign out, security settings) and Reports
(audit logs). A super admin has all of these. A custom role works if it includes those privileges.

**Demo mode:** opening `Index.html` straight in a browser runs it with sample data and no Google connection. Use it for training.

## IP lookup (location and VPN flags)
Off until set up. When turned on, **Look up IP locations** (log panels) and **Look up these IPs** (Case setup) send
**only the IP addresses** to proxycheck.io over HTTPS, and only when clicked. Private addresses are never sent.
Each IP is flagged as **VPN**, **Proxy**, **TOR**, **Outside [home state]**, **Hosting/datacenter** or **Location unknown**,
or shown as the home state's name. Results go to the case Sheet's **IP lookups** tab and the Evidence tab's **IP lookup flags** column.

To turn it on:
1. Get district approval to send IP addresses to proxycheck.io. Check its terms and privacy policy against board policy and
   any student data privacy agreement requirements.
2. Create a proxycheck.io account and copy its API key. The free tier is reported as 1,000 queries a day with a key.
3. Add the Script Property `PROXYCHECK_KEY` with that key. Never put the key in the code.
   Optional: set `HOME_STATE` to a two-letter state code (default `MI`). The flag then reads "Outside [that state]".
4. Update `appsscript.json`. It adds the `script.external_request` scope and limits outside requests to `https://proxycheck.io/`.
   Each analyst is asked to approve the new permission once.

Locations are approximate. Mobile carrier and school-network IPs can show a neighboring state, so treat a flag as a lead, not proof.

## User guide
The console has a built-in **User guide** page. Open it with the header button or from the left menu.
Every step has a **? How to do this step** link to its section. The log panels, GAM command panels and account actions also link to their sections.

To put the guide on the Google Site:
1. Upload `docs/User-Guide.docx` to Google Drive and open it with Google Docs (edit it for your district).
2. Share the Google Doc with IT security staff only (view access).
3. In Google Sites, add a page named *User guide* → **Insert → Docs** → choose the Doc.
4. On the console page of the Site, add a link next to the console button: “Read the user guide”.
5. Optional: put the Google Doc link in the `GUIDE_URL` Script Property so the console links to it too.

## Maintenance note
`Index.html` deliberately contains no code comments and no `//` (web addresses in its script are built as
`'https:' + '/' + '/…'` or written with `&#47;&#47;`). A copy/paste path once stripped comments and cut a quoted
`https://` address, which broke the page. Keep it that way when editing, and after any change recompute the
fingerprints in `Code.gs` (`INDEX_SHA256`, `INDEX_LENGTH`, `INDEX_LINE_HASHES`) so `?diag=1` can name damaged lines.

## Known limits
- The Reports API returns events for the *actor* (the compromised user). It covers the guide's
  “Owner is [compromised user]” filter for most logs. If the Gmail log will not load, use the
  Admin console's Security investigation tool. Gmail log events are not offered through the API in every edition.
- The Admin SDK can only turn 2SV off as a whole, which removes every method. To remove a single
  attacker-added method, use the Admin console.
- **Blocked addresses** must be removed from inside the user's own Gmail settings, as the guide says.
- Up to 5,000 events are loaded per log. Narrow the window if the tool shows a truncation warning.
- Phishing searches read up to 20,000 domain events per search. The Gmail event and parameter names used for
  matching (`rfc2822_message_id`, `subject`, `source.address`) and for the interaction counts have not yet been
  checked against a live district tenant. Verify the first real search against the Security investigation tool.

## Differences from the guide (please confirm before relying on them)
1. **Delete delegate:** the guide prints `delete filter [filterID]` under delegates, which looks like
   a copy error. The tool uses `gam user [email] delete delegate [delegateEmail]`.
2. **Revoke token:** the PDF prints `delete token [clientID]`. The tool uses `delete token clientid [clientID]`,
   which matches the copy you pasted from the website.
3. **Calendar evidence:** uses the PDF's `gam calendar [email] print events query "…" todrive`.
   The website text you pasted says `gam user`.
4. **Reset password:** this action comes from the flowchart (“Reset passwords and revoke active sessions”).
   The written guide doesn't include it.
5. **Gmail export folder:** quoted, with a folder path you choose (default `C:\GAM\Evidence`).
6. **Phishing, remove from all inboxes:** the guide shows the one-user command. The tool adds a
   `gam all users delete messages …` form. Run the one-user form first and check what GAM reports.
7. **Phishing, escalation:** the guide links to an outside copy of the compromise workflow. The tool uses its own
   Compromised account workflow instead.
8. **Phishing, site takedown resources:** the guide mentions a "Site Takedown Resources" document. No link is
   available in the tool; use the district's copy.

## Credits
The workflows follow two guides and their decision flowcharts written by the **Ottawa Area Intermediate School
District (OAISD) Cyber Security Operations Center (CSOC)**: *Google Workspace User Compromise Remediation*
(updated 09/03/2026) and *Google Workspace Phishing Remediation* (updated 09/04/2026). The original guides are
on the [OAISD CSOC technical documentation page](https://www.oaisd.org/programs-services/innovation-technology-information-security/technology-services/cyber-security-operations-center-csoc/technical-documentation). This project is not an official OAISD product; any
errors in the tool are its own. Always check the current guides for changes.

## Contributing
Issues and pull requests are welcome. Please never include real student or staff data, real case Sheets,
API keys, or screenshots of live tenants in an issue or pull request. See [SECURITY.md](SECURITY.md) for
reporting security problems privately.

## Disclaimer
This tool is provided as is, without warranty (see [LICENSE](LICENSE)). Test it with a test account in a test
OU before using it on a real incident. Each district is responsible for following its own board policy,
FERPA, COPPA and state law when handling incident data.

## License
[MIT](LICENSE)
