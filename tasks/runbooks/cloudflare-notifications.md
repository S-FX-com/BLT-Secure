# Runbook — Cloudflare notifications for a BLT Secure site (spec 08c)

Operator-level, done once per Cloudflare account in the dashboard. Not plugin code, on purpose:
creating notification policies (`POST /accounts/{id}/alerting/v3/policies`) needs the account-wide
*Notifications: Edit* permission, which must never live in a per-site plugin token (spec 09 token model,
decision 7 of 2026-12-28).

## What exists on which plan

| Alert | Plans | Fires on |
|---|---|---|
| HTTP DDoS Attack Alerter | Free, Pro, Business, Enterprise | A DDoS attack Cloudflare mitigated at layer 7 |
| Advanced HTTP DDoS Attack Alerter | Enterprise | Same, with per-zone/hostname filters |
| Security Events (WAF) | Business, Enterprise | A spike in firewall events for a zone (not every event) |
| Advanced Security Events | Enterprise | Same, filterable by action/service/rule |

Sources: https://developers.cloudflare.com/ddos-protection/reference/alerts/ and
https://developers.cloudflare.com/waf/reference/alerts/. Per-event alerting does not exist; the plugin's own
Slack/email alerting covers lockouts and findings, and the Timeline tab shows edge events from Analytics.

## Steps (dashboard)

1. Cloudflare dashboard → account → **Notifications** → **Add**.
2. Pick **HTTP DDoS Attack Alerter** (every plan). Name it `BLT Secure — DDoS — <site>`.
3. Destination: the same Slack channel or inbox the plugin alerts to (Alerts settings in BLT Secure), so one
   place shows both edge and site events. Webhooks need to be added under Notifications → Destinations first.
4. Save. Repeat per account (alerts are account-scoped; add zone filters only on plans that offer them).
5. On **Business or Enterprise** zones, also add **Security Events** with the zone selected. Leave the default
   "spike" sensitivity; it fires on anomalies, not on each blocked request.
6. Test: Notifications → the policy → **Test**, and confirm the message arrives.

## If using the API instead

Verify the `alert_type` string in the current reference before use — names have changed before:
https://developers.cloudflare.com/api/resources/alerting/subresources/policies/methods/create/ . Run it with
an operator token that has *Notifications: Edit* and nothing else, from an operator machine, never from a site.
