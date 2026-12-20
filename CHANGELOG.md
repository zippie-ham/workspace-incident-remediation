# Changelog

## Unreleased (build 2026-12-20a)
- 2-Step Verification methods: new "Open user’s Security page" button opens the account's Security page in the
  Admin console, so an analyst can remove only the attacker's method. If the account details are not loaded yet,
  the button reads "Find user’s Security page" and loads them first.

## Build 2026-12-18a
- Removed the guide authors' name and website from the tool, README and User Guide. Links shown in the page are now
  allowed only to Google addresses.

## Build 2026-12-17e
- **Dashboard colour:** tiles that can need attention are tinted with a coloured number. Red: cases open more than 7 days,
  alerted accounts without an open compromise case, accounts disabled by Google. Amber: cases open (none over 7 days), or
  sign-in alerts that all have cases. Green: none. Other tiles are neutral grey. Each tile's text still states the
  reason, so colour is not the only cue. Works in Light, Dark and High contrast; prints in light colours.

## Build 2026-12-17d
- **Step guide:** each compromise step with a log shows an "On this step" to-do list: load the log, look up IP locations,
  save evidence, answer the question, checklist. Items turn green when done; the next one, and its button on the page,
  is outlined and marked **Next**. Click an item to jump to it.
- **Reminder before moving on:** the Next button at the bottom lists anything not done. **Stay on this step** goes back to
  it; **Continue anyway** moves on and stops the reminder for that step.
- **Select case IP and flagged rows** ticks the rows worth saving; **Nothing to save** records in the Action log that a log
  was reviewed with nothing to keep. Evidence saved (or "nothing to save") is remembered in the case.
- **First-time step tour:** opens the first time an analyst works a step (after the main tour); replay it with
  **How this works**. Saved on the analyst's account (User Properties).
- The page now knows IP lookup is set up even when no case was open when it loaded.

## Build 2026-12-17c
- Turning on automatic IP lookup now takes effect on Sign-in alerts straight away, without clicking Refresh.

## Build 2026-12-17b
- **Automatic IP lookup on Sign-in alerts** (Settings → IP lookup, off by default, settings admins only): when on,
  opening Sign-in alerts looks up the alert IPs (up to 100 per load) without a click. Only IP addresses are sent;
  district and private IPs never are, and lookups are reused for 6 hours. Case IP lookups still need the button.
  Turning it on or off is recorded in Last settings change, and the setup check shows whether it is on.

## Build 2026-12-17a
- **Sign-in alerts:** a new page under Dashboard lists Google's own sign-in alerts for every account from the Login
  audit log: suspicious sign-ins (including less secure app and programmatic), government-backed attack warnings,
  accounts Google disabled (hijacked, password leak, spamming) and 2-Step Verification turned off. Pick a period
  (24 hours to 180 days) and an alert type, filter by account, IP or place, show only accounts without a case, and
  hide names when sharing a screen. Up to 500 alerts of each type are read; a type that cannot be read is named.
- **Open compromise case** on an alert fills in Case setup with the account, the alert IP (left out when it is a district or
  private IP), a window starting a day before the alert, and First reported set to the alert time. The case's Action log
  records "Opened from sign-in alert". Accounts that already have an open compromise case show **Go to case** instead.
- **Look up IPs** on Sign-in alerts uses the same IP lookup as cases, without needing a case: only IP addresses are sent,
  district and private IPs never are. Lookups are cached for 6 hours (IP facts only), so opening a case from an alert
  does not send the same IP again.
- **Dashboard:** a "Suspicious sign-ins, last 30 days" section shows alert counts, accounts affected, accounts with an
  open compromise case and accounts disabled by Google, with charts by alert type and by week. Counts only: no names or IPs.
- The tour has a stop for Sign-in alerts. Wide tables now scroll inside their box instead of widening the page.

## Unreleased (build 2026-12-12z)
- **First-time tour:** help bubbles walk a new analyst through the workflows, Cases (taking the lead), starting a case,
  the step menu, the Dashboard, help and themes (9 short stops). It starts automatically the first time an analyst opens
  the tool; finishing or skipping it is saved on their account (User Properties) so it does not appear again.
  **Take the tour** at the bottom of the left menu replays it, and the demo-mode banner has a link to it.
- The tour works with the keyboard (Next, Back, arrow keys, Esc), moves focus to its buttons, fits narrow screens and
  follows the chosen theme. It is hidden when printing.

## Build 2026-12-12y
- **Themes:** a picker in the header offers **Match my device** (the default: follows the computer's light or dark
  setting), **Light**, **Dark** and **High contrast**. Each analyst's choice is saved on their own Google account
  (User Properties) and loaded with the page; the browser also remembers it so the page opens in the right theme.
- Dark theme colours were contrast-checked: body text about 13.7:1, muted text 7.4:1, warnings and error text above 7:1.
  Dashboard chart colours were checked against the dark background, and the US-state map uses a dark-mode colour ramp.
- High contrast: black text and borders, thicker borders on buttons, fields and cards, underlined links and a strong
  focus outline.
- Printing always uses the light theme. The district colour band is the same in every theme.

## Build 2026-12-12x
- Gmail log rows show the delivery stage from `message_info.action_type`, for example "delivery · received (1)" or
  "delivery · reported spam / phishing (69)", using the stage meanings in Google's Gmail log schema. A code that is not in the schema shows as "stage not in Google's schema (code)" (a live
  test showed code 71).
- The domain Gmail search summary adds "N message(s) to N recipient(s)", and the Recipients table's **Delivered**
  column counts messages, not log events. One message makes several delivery events (one per stage), so the counts
  now line up with the Admin console's Security investigation tool, which lists one row per message.

## Build 2026-12-12w
- The page loads the saved IP lookups for both open cases (compromise and phishing) in one server call when it opens,
  instead of one call per case type (one on load, another on switching case type).

## Build 2026-12-12v (not released separately)
- When the file check shows the analyst's own view was not logged, it says the file is almost certainly owned outside
  the district, how to confirm the owner, and what to use instead: the file's Version history (edits, not views),
  Users who interacted, the Security investigation tool and the recipients.

## Build 2026-12-12u (not released separately)
- **Who opened the linked Google file?** When the search finds nothing, a **Why no matches?** section checks the
  analyst's own Drive events (last 3 days, no filter): whether any is for the file, the newest event time, and the 8
  newest events. That tells a file owned outside the district, a log delay and a filter problem apart. If the analyst's
  own event for the file is there but the `doc_id` filter returned nothing, every Drive event from the case start is
  read and matched in the tool instead.

## Build 2026-12-12t (not released separately)
- **Who opened the linked Google file?** searches from the case start until now, not to the case end, because people
  often click days after the email arrived. The result shows the time range searched.

## Build 2026-12-12s (not released separately)
- **Who opened the linked Google file?** on Determine scope: paste the Docs, Sheets, Slides, Forms or Drive link from
  the email and the tool reads the domain's Drive log (`doc_id` filter) for views, edits and downloads in the case
  window. Google's Gmail log, as read through the Reports API, has no link-click events, so this is the click evidence
  for Google-file phishing. District-owned files only. Users can be added to Users who interacted from the table.
- **Reported phishing / spam** column in Recipients and interaction (Gmail action type 69).
- The delivery-only warning now says plainly that this log has no clicks and points to the new search.

## Build 2026-12-12r (not released separately)
- The left menu has its own scroll bar: it stays beside the page while the page scrolls, keeps its place between
  steps, and scrolls the current step into view. On narrow screens it stays above the page as before.

## Build 2026-12-12q (not released separately)
- The parallel domain search reads up to 300,000 events (was 100,000); the 4-minute stop still applies. Only events
  within a second of a slice edge are remembered for duplicate checks, to keep memory low.
- **Recipients and interaction** warns when only delivery events were found: in some tenants this log has no opens,
  clicks or downloads, so an empty column does not mean nobody clicked.

## Build 2026-12-12p
- Sender search fixed for Gmail logs with no sender field (seen in a live tenant: only `message_info.*` and
  `event_info.*` fields). When an event has no sender field, the sender address is looked for in any of its fields.
  Events that do have a sender field still need an exact match.
- **Why no matches?** says which details were searched and suggests the Message-ID when the log has it.

## Build 2026-12-12o (not released separately)
- A domain search that finds nothing shows **Why no matches?**: the field and event names seen in the first 3,000
  events and how many had a Message-ID field. Names only, never values, addresses or message content.
- The parallel domain search reads up to 100,000 events (was 20,000); the 4-minute stop still applies. The
  one-page-at-a-time fallback keeps 20,000.
Speed fixes. Replace `Code.gs`, `Index` and `appsscript.json`; no new permission.
- Case setup's **Save changes** saves once: the button is disabled while saving, a Save with nothing changed does
  nothing, and the Summary tab is updated in one read and one write.
- Domain Gmail and Calendar searches read the window in up to 6 slices at the same time, with the analyst's own
  sign-in. The manifest allows `https://admin.googleapis.com/` for this. Without it, the search falls back to one
  page at a time and the page says so. Google's "slow down" answers are retried. Events at slice edges are counted
  once. A search that stops early now says how much of the window it covered.
- Checkboxes and Yes / No / Not sure answers update on screen straight away. Saves run in the background, one at a
  time, so fast clicking never trips the "another analyst just updated this case" check. If a save fails, the box
  or answer goes back and an error is shown.
- Each click opens the case Sheet once instead of twice.
- Opening a case is faster: the Summary tab is written in one step, the case Sheet and Case index are opened once,
  and the phishing case is only read when escalating from it.
- A domain Gmail search no longer rewrites the case Sheet and the Case index every time. The recipient count is saved
  only when it changes, and the index picks it up on its normal refresh (at most 10 minutes) or when the case closes.
- Saving a case clears only the rows it used on the hidden state tab, not the whole tab.
- Log pulls write their page count, event count and time to the Apps Script execution log (counts only, no names).

## Build 2026-12-12i
Security review of the day's changes:
- Formula injection: text written to case Sheets and the Case index (Summary, Action log, Notes, Decisions, Users who
  interacted, Evidence, IP lookups) that starts with = + - @ is now stored as text. Before, an attacker-written email
  subject or file name saved to a case could run as a Sheets formula (for example IMPORTXML) when the Sheet was opened.
- Case state from the shared `_case_state` tab is validated on every read (must match its Sheet, Google-only links,
  district accounts only, valid IPs). Links shown in the page are allowed only to Google addresses, so an
  edited index or state cannot plant a javascript: link.
- Opening a case from the index now checks that its Sheet is in the case folder and matches the row.
- The shared script cache re-checks each analyst's Drive access, so it cannot be used to read a case Sheet the
  analyst cannot open.
- Rebuild index (no case folder) only reads case Sheets the analyst owns, not Sheets shared with them.
- The `_case_state` tab is protected with a warning before edits.

## Build 2026-12-12h
- New **Dashboard** (left menu): totals, open cases and cases open over 7 days, cases per month, median response
  times (contain, secure, remove message) overall and by month, outcomes, compromised accounts by type, attack
  locations (countries and a US state tile map), phishing funnel, and cases led per analyst. Year and workflow filters.
- **Export CSV** (formula-safe) and **Print** for the dashboard; **Rebuild index** re-creates index rows from the
  case Sheets (settings admins in team mode).
- Optional **First reported** time and **Account type** (Student / Staff / Other) when opening a case or on Case setup.
- The tool now records the first containment action, "Account secured? Yes", message removal, phishing recipient
  counts and the country/region of looked-up case IPs, and adds 15 reporting columns to the Case index.
- Notifications stack instead of overlapping (at most three at a time).

## Build 2026-12-12g
- Step pages: decision questions and the checklist moved to the bottom of each step, just above Findings / notes
  and the Next button, so you review evidence and take actions first, then answer without scrolling back up.
- New **Deciding** box at the top of each step: the question(s) the step settles, your answer, what to do next and
  checklist progress, with a **↓ Answer and checklist** jump button. Answer hints now say "above" where they
  point to action panels.

## Build 2026-12-12f
- Team cases: several cases can be open at once. New **Cases** page (left menu and **Switch case** in the header)
  lists open cases and cases closed in the last 30 days; **Work on this case** switches to one. When a case folder
  is set, every analyst sees every case and several analysts can work one case at the same time.
- Case team: lead analyst and supporting analysts (from ALLOWED_ANALYSTS), set on Case setup or with
  **Join as supporting analyst**. Every analyst who worked a case is recorded. Written to the case Sheet Summary.
- New **Case index (CONFIDENTIAL)** Sheet with one row per case (status, dates, analysts, linked cases, links;
  no account names), for reporting. Filed in the case folder in team mode.
- Case working state moves from each analyst's user properties into a hidden `_case_state` tab in the case Sheet.
  Saves use a lock and a revision check so two analysts never overwrite each other. Open cases from earlier
  builds move over automatically.
- **Close case** now marks the case closed for the whole team (Closed / Closed by in the Summary and index).
- Escalating a phishing user no longer requires closing your current compromise case; both cases record the link.
- Case IDs opened in the same minute get -2, -3, … so they stay unique across the team.

## Build 2026-12-12e
- Settings, Branding: optional case ID prefix (XYZ-CASE-…, XYZ-PHISH-…, also in Sheet and subfolder names) and
  header colour (preset or custom district colour).
- Red banner when the signed-in account's domain is not on ALLOWED_DOMAINS (wrong district's console or account).
- README: running one copy per district, per-district checklist, launcher page and updating copies with clasp.
- Settings: district name (header, browser tab and the notice to a sender's IT staff) and known district IPs
  (IPv4/IPv6 addresses or ranges with labels). District IPs are tagged in every log and in Evidence, never sent
  to the IP lookup service, never counted as flagged, can be hidden, and are warned about if entered as case IPs.
- New Settings page (left menu, under Help): case folder in Google Drive with an optional subfolder per case,
  home state for IP flags, and user guide link. Viewable by all analysts; only SETTINGS_ADMINS can save.
  Access lists and the IP lookup key stay in Script Properties only.
- New case Sheets are filed in the case folder (each in its own subfolder by default). If filing fails, the case
  still opens in the analyst's My Drive with a warning. Filed cases get a Case folder button in the header.
- appsscript.json adds the Google Drive scope (each analyst approves once). Diagnostics check the case folder.
- Phishing step 8 (Site takedown): save the phishing page URL to the case (stored as text, never opened) and
  get the Google Safe Browsing report form values to copy: report type, threat type, URL and an
  "Additional details" text under 800 characters. The URL is added to the case Sheet Summary and case summary.
- Phishing step 7 (Communicate & block sender): new "How to create the compliance rule" section with Admin
  console steps for a content compliance rule that quarantines the sender, plus copy buttons for the sender,
  @domain and suggested temporary and permanent rule names. Matching section added to the user guide.
- Name changed to "Workspace Incident Remediation" in the user guide, READMEs, LICENSE and Code.gs header.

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
