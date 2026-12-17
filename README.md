# Workspace Incident Remediation

An Apps Script web app that you can embed in Google Sites. It has two workflows, chosen with the
buttons in the header:

- **Compromised account**: the **Google Workspace User Compromise Remediation** guide (updated 09/03/2026)
  and its decision flowchart.
- **Phishing email**: the **Google Workspace Phishing Remediation** guide (updated 09/04/2026)
  and its decision flowchart. See [Phishing email workflow](#phishing-email-workflow).

Several cases can be open at once, and a phishing case and a compromise case can be worked side by side.

- **Team cases (optional):** set a shared case folder and every analyst sees every case, with a lead analyst,
  supporting analysts and a Case index Sheet. See [Team cases](#team-cases-case-teams-and-the-case-index).
- **One decision at a time:** each step opens with a *Deciding* line that shows the question and what happens next;
  the evidence and actions follow, and the Yes / No / Not sure answer and checklist sit at the bottom of the page.
- **Dashboard:** case counts, response times, outcomes, attack locations and a phishing funnel, with CSV export and
  print. See [Dashboard and reporting](#dashboard-and-reporting).
- **Themes:** Match my device, Light, Dark or High contrast, chosen in the header and saved for each analyst.
- **First-time tour:** help bubbles show new analysts where things are; replay it with **Take the tour** in the left menu.
- **Step guide:** an "On this step" to-do list on each step, the next button to press outlined, a reminder before moving on with work undone, and a short first-time tour of a step.
- **Sign-in alerts:** Google's suspicious sign-in alerts for every account, with one click to open a compromise case filled in from the alert; the Dashboard shows the 30-day counts.
- **Every step is recorded** in a confidential Google Sheet for each case. See [Case record](#case-record-documentation-and-ferpa).

Built for K-12 IT and security staff who use Google Workspace and [GAM](https://github.com/GAM-team/GAM).
Not affiliated with or endorsed by Google.

| Phishing: recipients and interaction | Phishing: users who interacted |
|---|---|
| ![Determine scope screen](docs/screenshots/phishing-scope.png) | ![Users who interacted screen](docs/screenshots/phishing-users.png) |

| Compromised account: detection | Compromised account: account secured? |
|---|---|
| ![Detection screen](docs/screenshots/compromise-detection.png) | ![Account secured screen](docs/screenshots/compromise-secure.png) |

| Cases (shared with the team) | Dashboard |
|---|---|
| ![Cases screen](docs/screenshots/cases.png) | ![Dashboard screen](docs/screenshots/dashboard.png) |

Screenshots use the built-in demo mode with sample data only.

## Files

| File | What it is |
|---|---|
| `Code.gs` | Server code (Apps Script) |
| `Index.html` | The web page (HTML file named **Index** in Apps Script) |
| `appsscript.json` | Apps Script manifest: advanced services, permissions, allowed outside addresses |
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
Gmail (or Calendar) audit log for the case window (user key `all`), up to 300,000 events or about 4 minutes, and keeps
the events that match. To go faster, it cuts the window into up to 6 slices and reads them at the same time, with
the analyst's own sign-in (it calls `https://admin.googleapis.com/`, allowed in `appsscript.json`). If the manifest
does not allow that address, it searches one page at a time and says so. Keep the window short (the hours around
delivery). If it stops early, it says how much of the window it searched; shorten the window or use the Admin
console's Security investigation tool.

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

## Team cases, case teams and the case index
Several cases can be open at once, and the whole team can work them together.

- **Cases page** (top of the left menu, or **Switch case** in the header): every open case with its type, age,
  lead analyst, supporting analysts and last update, plus cases closed in the last 30 days. **Work on this case**
  makes a case the one you are working on in its workflow. **New compromise case** / **New phishing case** start
  another without closing anything. A case stays open until someone clicks **Close case**.
- **Team cases** turn on when a case folder is set on the Settings page: every analyst sees every case, and several
  analysts can work the same case at once. Each action is saved straight away and logged with the analyst's name.
  If two saves of the same case land at the same moment, the second is refused with a message to reopen the case
  and retry, so nobody silently overwrites a teammate. Without a case folder, each analyst sees only their own cases.
- **Case team:** each case has a **lead analyst** (the analyst who opens it, by default) and optional **supporting
  analysts**, both chosen from `ALLOWED_ANALYSTS`. Change them on Case setup, or click **Join as supporting analyst**.
  The tool also records every analyst who worked the case. Roles go to the case Sheet's Summary tab and the case index.
- **Escalation:** opening a compromise case from a phishing case links the two both ways (Linked cases).
- **Case index (CONFIDENTIAL):** a Google Sheet with one row per case: Case ID, Type, Status, Opened, Opened by,
  Lead analyst, Supporting analysts, Analysts who worked, Last updated, Last updated by, Closed, Closed by,
  Linked cases, Case Sheet, Case folder and Sheet ID. It holds no account names. It is created when the first case is
  opened, filed in the case folder in team mode, and found by its ID in the `CASE_INDEX_ID` property. Columns are
  matched by header, so you may add your own columns to the right. The Dashboard reads it (see below).
- **Where case state lives:** each case Sheet has a hidden `_case_state` tab that the tool uses to save its working
  state. Do not edit or delete it. Cases opened with an earlier build are moved there automatically the next time
  the analyst who opened them opens the tool.

## Sign-in alerts
**Sign-in alerts** (left menu, under Dashboard) lists Google's own sign-in alerts for every account, read from the
Login audit log (suspicious sign-ins, government-backed attack warnings, accounts Google disabled, 2-Step Verification
turned off). It needs no open case. Filter by period, type, account, IP or place; **Hide names** shortens account names.
**Open compromise case** fills in Case setup with the account, the alert IP (unless it is a district or private IP),
a window starting a day before the alert and First reported set to the alert time; the case log records that it came
from the alert. Accounts with an open compromise case show **Go to case**. **Look up IPs** sends only IP addresses and
never district or private ones. A settings admin can turn on **Look up IPs automatically on the Sign-in alerts
page** (Settings → IP lookup, off by default), which looks up up to 100 alert IPs when the page opens. An alert is not proof of a compromise: decide on the Detection step.

## Dashboard and reporting
**Dashboard** (top of the left menu) reports on the Case index: pick a year (or the last 12 months) and a workflow.
It shows case-level facts only (IDs, dates, analysts, counts, countries and US states), never account names or IPs.

- **Totals:** cases by workflow, open now, and cases open more than 7 days (listed with the lead analyst).
- **Cases opened per month** (stacked compromise and phishing) and **response times by month**.
- **Response times** are medians measured from the optional **First reported** time (entered when opening a case or
  later on Case setup), otherwise from when the case was opened:
  - *Contain*: the first revoke sessions, password reset or suspend done in the tool.
  - *Secure*: "Account secured?" answered Yes.
  - *Remove message*: the phishing checklist item "Remove the message from all inboxes" ticked.
- **Outcomes** (from the Detection and Users who interacted answers) and **compromised accounts by type**
  (the optional Student / Staff / Other field on compromise cases).
- **Attack locations:** countries and a US state tile map, counted from each case's own IPs after
  **Look up these IPs** has been run. Only the country and region are stored; district and private IPs are never looked up.
- **Phishing funnel:** recipients found by the Gmail log search, users who interacted, users who entered information,
  and compromise cases opened from those phishing cases.
- **Cases led per analyst** and supporting roles.
- **Suspicious sign-ins, last 30 days:** alert counts, accounts affected, accounts with an open compromise case and
  accounts disabled by Google, by alert type and by week. Counts only.
- **Export CSV** (the filtered case rows) and **Print** (the page without the menu). Both are confidential records.
  CSV cells that start with `=`, `+`, `-` or `@` are prefixed so spreadsheets do not run them as formulas.
- **Rebuild index:** re-creates index rows from the case Sheets (the case folder and its subfolders in team mode,
  settings admins only; otherwise the case Sheets the analyst owns). Rows are matched by Sheet ID, so it is safe to repeat.

New index columns: Account type, First reported, Contained, Hours to contain, Secured, Hours to secure, Message removed,
Hours to remove, Outcome, Recipients, Users who interacted, Entered information, Escalated to compromise,
Attack locations, Flagged attack IPs. They are added to an existing index automatically. Cases opened before build
2026-12-12h have no response times for actions taken before the update.

## Security model
- **Execute as: User accessing the web app.** Every API call uses the analyst's own admin
  privileges, and the app holds no stored credentials. A user without the needed admin role gets
  "not authorized" from Google.
- **Analyst list (fails closed).** Only emails in the Script Property `ALLOWED_ANALYSTS` can use the tool.
- **Settings admins (fails closed).** Only emails in the Script Property `SETTINGS_ADMINS` can change the Settings page.
  Access lists (`ALLOWED_ANALYSTS`, `SETTINGS_ADMINS`, `ALLOWED_DOMAINS`) and the `PROXYCHECK_KEY` can only be changed
  in the Apps Script editor, never from the app.
- Changes are allowed only on the account in the open compromise case, or on users listed under
  "Users who interacted" in the open phishing case. Each one requires retyping the account email.
- **Team cases** need access to the case Sheets: analysts work cases through the case folder's sharing.
  An analyst who cannot open a case's Sheet is told to ask the lead analyst, and nothing is changed.
- **Case folder sharing is the trust boundary for team cases.** Anyone with edit access to the case folder can edit
  case Sheets and the Case index, including the hidden `_case_state` tab (it shows a warning before an edit). Give the
  folder only to staff on `ALLOWED_ANALYSTS`. The tool still checks what it reads: the state must belong to its Sheet,
  links must be Google Docs/Drive links, accounts must be in `ALLOWED_DOMAINS`, and a case opened from the index must
  be in the case folder and match its row.
- **Formula-safe Sheets.** Text written to case Sheets and the index that starts with `=`, `+`, `-` or `@` (for example
  an attacker-written email subject or file name) is stored as plain text, never run as a formula. CSV exports do the same.
- The shared cache never lets an analyst read a case Sheet they cannot open: access is re-checked against Drive.

## Setup (about 15 minutes)
1. Go to <https://script.google.com>, create a **New project**, and name it *Incident Remediation*.
   (Updating an existing project? Replace `Code.gs`, `Index` and the manifest. Build 2026-12-12c added the Google Drive
   scope for filing cases in a folder, so each analyst approves the new permission once. Build 2026-12-12f adds team
   cases: no new permission, and open cases move to the new storage by themselves. Set a case folder first if you
   want cases shared with the team. Build 2026-12-12g moves each step's decision and checklist to the bottom of the
   page, with a Deciding box at the top. Build 2026-12-12h adds the Dashboard (no new permission). Build 2026-12-12i
   is a security update: install it. Build 2026-12-12z makes clicks, saving, opening a case and domain Gmail searches faster. Replace the manifest
   too: it allows `https://admin.googleapis.com/` for the faster search. No new permission.)
2. **Project Settings → Show "appsscript.json" manifest file in editor**. Replace the manifest with this folder's `appsscript.json`.
3. Replace `Code.gs` with this folder's `Code.gs`. Add an HTML file named **`Index`** and paste in `Index.html`.
4. **Project Settings → Script Properties**. Add:
   - `ALLOWED_ANALYSTS`: for example, `tech1@yourdistrict.org,tech2@yourdistrict.org`
   - `ALLOWED_DOMAINS` (recommended): for example, `yourdistrict.org,students.yourdistrict.org`
   - `SETTINGS_ADMINS` (recommended): the analysts who may change the in-app **Settings** page. Until it is set, Settings is read-only.
5. The manifest already turns on the Admin SDK advanced services (`AdminDirectory`, `AdminReports`).
   If you are asked to, turn on the **Admin SDK API** in the project's Google Cloud project.
6. **Deploy → New deployment → Web app**. Set *Execute as: User accessing the web app* and
   *Who has access: Anyone within [your domain]*. Copy the `/exec` URL.
7. **Open the `/exec` URL directly once** and approve the permissions. Approval can fail inside a Sites embed.
8. In Google Sites, choose **Insert → Embed → By URL**, paste the `/exec` URL, and resize the frame to full width.
   Share the Site page with IT security staff only.
9. As a settings admin, open **Settings** (left menu, under Help) and set the case folder, home state and user guide link.
10. Before a real incident, test with a test account in a test OU.

## Settings page
**Settings** (left menu, under Help) applies to everyone who uses the tool. Its values are stored as Script Properties.
Anyone on `ALLOWED_ANALYSTS` can view it; only `SETTINGS_ADMINS` can save it.

| Setting | What it does |
|---|---|
| Case folder | A Google Drive folder (link or ID) where each new case Sheet and the case index are filed. Setting it also turns on **team cases** (every analyst sees every case). Not set: Sheets stay in the opening analyst's My Drive and each analyst sees only their own cases. |
| Each case in its own subfolder | On by default. Creates a subfolder named after the case ID and type (for example `PHISH-20261212-0930 Phishing email`) so exported evidence can be saved with the Sheet. |
| District name | Shown under the app name in the header and the browser tab, and used in the notice to a phishing sender's IT staff ("[District] received an email from…"). |
| Known district IPs | The district's own public IPs or ranges (IPv4 or IPv6, for example `192.0.2.10` or `192.0.2.0/24`), each with a label such as "Main office". Log rows from them get a **District: label** tag, also saved to the Evidence tab. They are never sent to the IP lookup service or counted as flagged, the logs can hide them, and a warning appears if one is entered as a case IP. Up to 25. |
| Case ID prefix | Optional 2–8 letters or digits put in front of case IDs, Sheet names and subfolder names (for example `XYZ-PHISH-20261212-0930`). Useful when staff track cases for several districts. |
| Header colour | Optional colour band across the top of the page: a preset or a custom district colour. Branding, and a quick way to tell district consoles apart. |
| Home state | The state used for the IP lookup "Outside [state]" flag (default Michigan). Same as the `HOME_STATE` Script Property. |
| User guide link | Link to the Google Doc copy of the user guide. Same as the `GUIDE_URL` Script Property. |

About the case folder:
- Every analyst needs Editor access to the folder (Contributor or higher on a shared drive). A **shared drive** is recommended,
  so case records belong to the district rather than to the analyst who opened the case.
- Limit who can open the folder: case Sheets are confidential. Folder and file names hold only the case ID and type.
- If filing fails (for example, an analyst lacks access), the case still opens, the Sheet stays in that analyst's My Drive,
  and the app and the case's Action log show a warning.
- A **Case folder** button appears in the header for cases that were filed.

**Admin roles needed:** user management (read, update, sign out, security settings) and Reports
(audit logs). A super admin has all of these. A custom role works if it includes those privileges.

**Demo mode:** opening `Index.html` straight in a browser runs it with sample data and no Google connection. Use it for training.

## Running the tool for several districts (ISDs and shared IT staff)
Run **one copy of the tool per district**, inside that district's own Google Workspace tenant. Each copy acts
only in the tenant of the person signed in, keeps its case records in that district's Drive (under that district's
records retention schedule and board policy), and has its own settings and access lists. A mistake or a
compromised account then affects one district, not all of them. A single console for several tenants would need
either stored cross-tenant credentials (such as a service account with domain-wide delegation in every district)
or an app that each district must trust from outside its domain; both add risk this tool is designed to avoid.

Staff who work for several districts need an admin account in each district's tenant, and should open each
district's console while signed in with that district's account.

### Per-district setup checklist
1. Signed in with an admin account **in the district's tenant**, create the Apps Script project. Keep it in a
   shared drive or under a district-owned account, so it does not depend on one person.
2. Follow **Setup** above: manifest, `Code.gs`, `Index`, Script Properties (`ALLOWED_ANALYSTS`, `ALLOWED_DOMAINS`,
   `SETTINGS_ADMINS`), Admin SDK, deploy as a web app, approve permissions.
3. Set `ALLOWED_DOMAINS` to the district's domains. The console then shows a red warning when someone opens it
   with an account from another domain, for example an ISD account or another district's account.
4. On **Settings**, set the **district name**, a **case ID prefix** (for example `XYZ`, so case IDs read
   `XYZ-PHISH-20261212-0930`), a **header colour** (a school colour, or one per district), the **case folder** and
   the district's **known IPs**.
5. Open `?diag=1` and confirm every check passes. Practise on a test account.
6. If the district uses IP lookup, add that district's own `PROXYCHECK_KEY` after its approval.

### A launcher page for staff
Make one restricted Google Sites page (or a Doc) for the staff who serve several districts, listing each
district's console link, district name and case ID prefix. Share it only with those staff. Each link opens that
district's own copy; nothing is shared between them.

### Updating several copies with clasp
Each copy is updated separately. Google's `clasp` command-line tool can push a new build to each project
without copy and paste (<https://github.com/google/clasp>). The outline below is a starting point; check the clasp
documentation for the version you install, because its commands and options change between releases.

1. Install Node.js, then run `npm install -g @google/clasp`.
2. For each district account, turn on the Apps Script API at <https://script.google.com/home/usersettings>.
3. Keep the build (`Code.gs`, `Index.html`, `appsscript.json`) in one folder, and make one folder per district
   holding only a `.clasp.json` file:
   ```json
   { "scriptId": "<Script ID from the district project's Project Settings>", "rootDir": "../build" }
   ```
4. For each district: sign in to clasp with that district's account (`clasp login`), then in its folder run
   `clasp push --force` (replaces the project's files and manifest).
5. Update the existing deployment so the `/exec` link stays the same, either in the editor
   (**Deploy → Manage deployments → Edit → New version**) or with `clasp deploy --deploymentId <ID>`.
6. Open each district's `?diag=1` to confirm the update arrived intact. If the manifest added a permission,
   each analyst approves it once.

GAM can hold one configuration per district as well; the GAM commands the console builds work in any tenant,
so switch to the district's GAM configuration before running them.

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
   Optional: choose the home state on the **Settings** page (default Michigan). The flag then reads "Outside [that state]".
4. Update `appsscript.json`. It adds the `script.external_request` scope and limits outside requests to `https://proxycheck.io/` (and, from build 2026-12-12l,
   `https://admin.googleapis.com/` for the faster phishing search).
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
5. Optional: paste the Google Doc link into **User guide link** on the **Settings** page so the console links to it too.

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
- The screen does not refresh by itself when a teammate changes a case you have open. Go to **Cases** and click
  **Go to case** to load the latest. Very large cases (many affected users and notes) skip the fast cache and load a
  little slower.
- Up to 5,000 events are loaded per log. Narrow the window if the tool shows a truncation warning.
- Phishing searches read up to 300,000 domain events per search (20,000 if the faster search is off). The Gmail event and parameter names used for
  matching were checked in one live tenant: `message_info.rfc2822_message_id` and `message_info.subject` are present,
  but there was no sender field, so a sender-only search looks for the address anywhere in each event. **Search by
  Message-ID when you can.** Google's Gmail log schema lists delivery stages and "report phishing / spam" (action type 69), not opens or
  clicks, and only `delivery` events appeared in that tenant. So the Opened and Clicked columns stay empty and the page
  says so. For a link to a Google Doc, Sheet, Slides, Form or Drive file, **Who opened the linked Google file?** reads
  the Drive log for views of that file from the case start until now (district-owned files only); confirm interactions with the Security investigation tool. If a search finds nothing,
  open **Why no matches?** under the results.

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
