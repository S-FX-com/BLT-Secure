# BLT Secure — Roadmap (recorded 2026-12-15)

Companion to `tasks/todo.md` (checklists), `tasks/hardening-plan.md` (Nov 2026 review), `tasks/lessons.md`
(gotchas) and `tasks/specs/` (build briefs). This file is the week-by-week schedule; the task board stays
the source of truth for acceptance criteria.

## What the plugin does

**Local hardening (works without Cloudflare).** Hidden login slug with a backup recovery URL, login lockout
per IP and username, pure-PHP TOTP 2FA with recovery codes and per-role policies, security headers with
report-only CSP, WP version hiding and user-enumeration blocking, XML-RPC kill switch, file-editor lockdown,
file-manager plugin blocker, and an upload guard that rejects disguised PHP.

**Detection and monitoring.** A daily Health Check with about 50 checks and one-click fixes, a core integrity
scanner against wp.org checksums, a plugin and theme baseline drift monitor, a signature-based malware scanner
with optional YARA acceleration, an ignore list and delete action for findings, a wp-admin activity log, and a
unified timeline that merges Cloudflare firewall events with local ones.

**Cloudflare edge (token-gated).** Managed WAF plus OWASP, custom rules for bad ASN, Tor and sensitive paths,
rate limiting, leaked-credential checks, country blocking, a Cloudflare Access app for wp-admin, IOC blocklist
sync into an edge IP list, and a one-click "Deploy all". Deploys are idempotent and plan-aware.

**Fleet and integrations.** Slack and email alerting, a legacy fleet reporter plus Worker/D1 dashboard, a trust
badge shortcode, GitHub-release auto-updater, and the Buoy findings bridge.

## Done vs pending

Phases 1 through 6 are complete, including the November 2026 deep security review that fixed serious defects
such as a lockout that never blocked and a bypassable hidden login. Pending work falls into three blocks:

- **Verification debt.** Not one manual smoke checklist in `tasks/todo.md` is ticked, including items marked
  MERGE GATE, the Free-plan Cloudflare run noted as "never run before", and the updater positive path.
  v1.1.1 shipped anyway on 2026-11-17. This is the biggest risk to client sites today.
- **Buoy link (Phase 7).** Stage 1 (spec 02) is coded but not staged. Stage 2 posture (spec 03), the
  critical-severity decision, Stage 3 commands (spec 04), and retiring the legacy dashboard (spec 06) remain.
  Stage 3 was approved by Shane on 2026-12-28 (all nine open decisions approved that day; see
  `tasks/decisions-request-2026-12.md`).
- **Phase 8 roadmap.** Eleven specs (01, 07–16): signed releases and CI hardening, Turnstile, consolidated
  Cloudflare attack rule, zone audit, vulnerability intelligence, checksum file monitor, resumable scanning
  with quarantine, enforced 2FA with passkeys, tamper-evident audit log, session hygiene, and a database
  injection scanner. Three need decisions first: token model (spec 09), feed licence (spec 10), and release
  key ceremony (spec 01).

## Schedule

Weeks start Monday, 2026-12-14. Late-December holidays count at half capacity.

| Week | Dates | Work | Decision needed by |
|---|---|---|---|
| 1 | Dec 14–18 | Stand up staging with a Free and a paid Cloudflare zone. Run all Phase 1–6 smoke checklists. Fix the crypto empty-string bug and the Windows scanner test. Send the nine open decisions to the owner. | — |
| 2–3 | Dec 21–Jan 1 | Spec 01: SHA-pinned actions, test-gated release, signed zips, release key ceremony. Run the three MERGE GATE items: updater positive path, upgrade from v1.1.0, Free-zone deploy. | Release key ceremony: Dec 21 |
| 4 | Jan 4–8 | Regression pass and tag v1.2.0. **Milestone 1: verified release, Jan 8.** | — |
| 5 | Jan 11–15 | Buoy Stage 1 staging smoke on both transports. Stage 2 posture in inventory. Resolve whether BLT Secure sends critical. | Stage 3 approval from Shane: Jan 11 |
| 6 | Jan 18–22 | Stage 3 `secure.*` commands. Spec 06: retire legacy fleet reporter and `dashboard/`. | — |
| 7 | Jan 25–29 | Buoy end-to-end test on a real site. **Milestone 2: Buoy link complete, Jan 29.** | — |
| 8 | Feb 1–5 | Spec 07: Turnstile. Spec 08: consolidated attack rule, Bot Fight Mode, notifications runbook. | Token model (spec 09): Feb 1 |
| 9 | Feb 8–12 | Spec 11: checksum verification and file-change monitor. Spec 14: tamper-evident audit log. | — |
| 10 | Feb 15–19 | Spec 09: zone audit and two-token split. | Feed licence (spec 10): Feb 15 |
| 11 | Feb 22–26 | Spec 12: resumable scanning and quarantine. | — |
| 12 | Mar 1–5 | Spec 10: vulnerability intelligence. Spec 15: sessions and credential hygiene. | — |
| 13 | Mar 8–12 | Spec 13: enforced 2FA, grace period, trusted device, passkeys. | — |
| 14 | Mar 15–19 | Spec 16: database injection scanner. Full regression and smoke. Tag v2.0.0. **Milestone 3: roadmap complete, Mar 19.** | — |

## Milestones

| Milestone | Date | Deliverable |
|---|---|---|
| 1 | 2027-01-08 | v1.2.0: every smoke checklist and MERGE GATE item ticked, signed release pipeline |
| 2 | 2027-01-29 | Buoy link complete (Stages 1–3), legacy fleet reporter and dashboard retired |
| 3 | 2027-03-19 | v2.0.0: all Phase 8 specs shipped, full regression passed |
