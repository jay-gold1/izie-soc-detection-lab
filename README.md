# Izie SOC Detection Lab (Splunk)

Splunk detections for a mobile-money payments app (Izie, M-Pesa payments for shops in Kenya).
I staged attacks against the app in a lab, loaded its security log into **Splunk Enterprise**, and
built **seven scheduled alerts mapped to MITRE ATT&CK**. Each one was tested against the attack log
and caught what it was built to catch.

**Skills shown:** Splunk data onboarding (JSON), SPL (`stats`, `bin`, `dc`, thresholds over time windows),
scheduled alerts and severities, MITRE ATT&CK mapping, triage of payment fraud and credential attacks.

## The alerts

| # | Alert | Fires when | MITRE ATT&CK | Severity | Lab result |
|---|---|---|---|---|---|
| 1 | PIN guessing | 5+ wrong PINs on one account in 10 min | T1110.001 Password Guessing | Medium | 1 account, 6 wrong PINs |
| 2 | PIN spraying | One IP fails sign-in on 5+ different accounts in 10 min | T1110.003 Password Spraying | High | 1 IP, 7 accounts |
| 3 | Callback with wrong secret | Payment confirmation arrives without the shared secret | T1190 Exploit Public-Facing Application | Medium | 1 event |
| 4a | Forged payment confirmation | Confirmation doesn't match the payment requested (amount, receipt, status, unknown request, malformed) | T1565.002 Transmitted Data Manipulation | High | 7 events |
| 4b | Replayed payment confirmation | Same confirmation 3+ times in 10 min | T1565.002 Transmitted Data Manipulation | Medium | 1 checkout, sent 3 times |
| 5 | M-Pesa prompt bombing | 5+ M-Pesa PIN prompts to one phone in 10 min | T1621 MFA Request Generation | Medium | 1 phone, 5 prompts |
| 6 | Business till changed | A shop's M-Pesa till is changed after the first one was set | T1098 Account Manipulation | High | 1 event |

The searches are in [`searches/`](searches). Every alert is scheduled hourly and triggers when the search
returns any results.

## Lab setup

- **SIEM:** Splunk Enterprise 10.9 (local install)
- **Data:** [`sample-data/izie-lab-attack.json`](sample-data/izie-lab-attack.json): 60 security events, one JSON object per line,
  from a staged attack run: sign-ins, wrong PINs, lockouts, PIN resets, admin access attempts,
  M-Pesa prompts and payment callbacks
- **Onboarding:** Settings → Add Data → Upload, source type `_json`, host `IZIE-LAB`, index `main`
- **Privacy:** phone numbers are never logged in full: only a keyed hash (to link events about one number)
  and a masked form like `2547*****577`. All numbers in the sample are generated test numbers.
- **Sanitised:** I removed deployment-specific events from this public copy of the log.

## Screenshots

| Alert | Search results | Alert settings | Saved alert |
|---|---|---|---|
| 1 PIN guessing | [results](screenshots/02-pin-guessing-results.png) | [settings](screenshots/02-pin-guessing-alert-settings.png) | [saved](screenshots/02-pin-guessing-alert-saved.png) |
| 2 PIN spraying | [results](screenshots/03-pin-spraying-results.png) | [settings](screenshots/03-pin-spraying-alert-settings.png) | [saved](screenshots/03-pin-spraying-alert-saved.png) |
| 3 Wrong secret | [results](screenshots/04-callback-wrong-secret-results.png) | [settings](screenshots/04-callback-wrong-secret-alert-settings.png) | [saved](screenshots/04-callback-wrong-secret-alert-saved.png) |
| 4a Forged | [results](screenshots/05-forged-confirmation-results.png) | [settings](screenshots/05-forged-confirmation-alert-settings.png) | [saved](screenshots/05-forged-confirmation-alert-saved.png) |
| 4b Replayed | [results](screenshots/06-replayed-confirmation-results.png) | [settings](screenshots/06-replayed-confirmation-alert-settings.png) | [saved](screenshots/06-replayed-confirmation-alert-saved.png) |
| 5 Prompt bombing | [results](screenshots/07-prompt-bombing-results.png) | [settings](screenshots/07-prompt-bombing-alert-settings.png) | [saved](screenshots/07-prompt-bombing-alert-saved.png) |
| 6 Till changed | [results](screenshots/08-till-changed-results.png) | [settings](screenshots/08-till-changed-alert-settings.png) | [saved](screenshots/08-till-changed-alert-saved.png) |

![PIN spraying: one IP tried 7 accounts in 10 minutes](screenshots/03-pin-spraying-results.png)

## Findings from the investigation

- **Log injection attempt (CWE-117).** One forged payment confirmation carried a line break and a fake log
  line inside `checkout_id`, written to look like a successful sign-in:
  `ws_CO\n{"log_type":"izie_security","event":"auth.login","outcome":"success"}`.
  The structured JSON logging escaped it, so Splunk kept it inside the field and no fake event appeared.- **Secrets stay out of the logs.** The callback route is logged as `daraja-callback/{token}`, so the alert
  records the attack without writing the secret into the SIEM.
- **Time zones.** Events are stamped in UTC (`10:30Z`), and Splunk shows them in East Africa Time (`1:30 PM`).
- **Baseline versus attack.** The log has two `business.till_changed` events. Alert 6 only fires on the one with an
  `old_short_code`, because a shop setting up its first till is normal.

## How to reproduce

1. Install Splunk Enterprise (the free trial works) and open `http://localhost:8000`.
2. Upload `sample-data/izie-lab-attack.json` with source type `_json`.
3. Paste a search from `searches/` and set the time range to **All time**. The events are dated 21 Dec 2026.
4. **Save As → Alert**, scheduled, trigger on number of results > 0, action **Add to Triggered Alerts**.

## Next

- Dashboard: alert counts and the attack timeline
- Incident report for the forged payment confirmation
- Live forwarding from a staging server into Splunk
