# Nine open decisions — request to the owner (2026-12-15)

Source: `tasks/hardening-plan.md` §2. Deadlines from `tasks/roadmap.md`. Each item gives the
question, what happens if nothing is decided, and a recommendation. A reply of the form
"1 yes, 2 no, 3 A, …" is enough; each answer becomes a DECISIONS entry.

| # | Decision | Blocks | Needed by |
|---|---|---|---|
| 9 | **Release key ceremony.** Buoy's agent release public key is a placeholder that fails closed. Run the ceremony now so signed BLT Secure zips (spec 01) reuse one key? *Recommend: yes, this week.* | Spec 01, Milestone 1 (Jan 8) | **Dec 21** |
| 1 | **Buoy `[HARD]` §6.2 new commands** — `secure.scan` (tier 1) and `secure.configure` (tier 3 + step-up). Needs Shane's written approval and a DECISIONS entry. *Recommend: approve `secure.scan` first; `secure.configure` can follow.* | Spec 04, Milestone 2 (Jan 29) | **Jan 11** |
| 2 | **Should BLT Secure send `critical` to Buoy?** Today capped at `high` because `critical` opens an incident and blocks automated updates. *Recommend: no until Buoy has a triage UI; keep the filter off by default.* | Spec 03 | Jan 15 |
| 6 | **Retire the legacy fleet reporter and `dashboard/`** once Stage 2 posture lands? *Recommend: yes; one dashboard fewer to secure.* | Spec 06 (week 6) | Jan 18 |
| 7 | **Cloudflare token model.** Split into an *enforce* token and a read-only *audit* token? May Buoy hold any Cloudflare token (D-2026-08-27-03 says no)? *Recommend: two tokens, Buoy holds none.* | Spec 09 | **Feb 1** |
| 3 | **TOR folded into the ASN challenge rule** (2 rules, fits Free plan's 5) vs keep 3 rules and accept a Free zone cannot hold every card. *Recommend: fold; Free zones are the ones that most need everything to fit.* | Spec 08 (week 8) | Feb 1 |
| 4 | **Host-scoped IP-list names.** Free accounts allow one custom list, so a second Free site in the same account cannot create its own. Accept and document, or share one list per account? *Recommend: accept; agencies are on paid plans.* | Spec 08 | Feb 1 |
| 5 | **Cloudflare "adopted vs created" on upgrade.** v1.1.0 records carry no ownership flag, so Remove no longer deletes this site's own Access app or IP list after upgrade. Keep the safe default, or delete legacy objects whose name matches the old fixed names? *Recommend: keep the safe default; print the manual cleanup steps in the card.* | MERGE GATE: upgrade from v1.1.0 (weeks 2–3) | Dec 21 |
| 8 | **Small policy calls:** (a) make core's "username not registered" login error generic; (b) require `list_users` for `/wp/v2/users` for logged-in subscribers (may break the author picker); (c) should `fleet_command` leave the shared event buffer? *Recommend: a yes, b no, c yes.* | Spec 15 | Mar 1 |

Not a decision but needed from the owner this week: credentials for a **staging site with one Free and
one paid Cloudflare zone**, so the Phase 1–6 smoke checklists and the three MERGE GATE items can run.

## Outcome — recorded 2026-12-28

The owner approved all nine on 2026-12-28, each as recommended above. Shane's approval covers
decision 1 (Stage 3 `secure.*` commands). If any answer differs from the recommendation, correct the
line here and the matching DECISIONS entry.

| # | Decision | Recorded answer |
|---|---|---|
| 9 | Release key ceremony | Yes — run it; signed BLT Secure zips (spec 01) reuse the Buoy key. |
| 5 | Adopted vs created on upgrade | Keep the safe default; print manual cleanup steps in the card. |
| 1 | Buoy `secure.scan` / `secure.configure` | Approved by Shane. Build `secure.scan` first; `secure.configure` follows. Still needs the dated entry in Buoy's `DECISIONS.md` before Stage 3 code starts. |
| 2 | Send `critical` to Buoy | No until Buoy has a triage UI; `blt_secure_buoy_allow_critical` stays off by default. |
| 6 | Retire legacy fleet reporter and `dashboard/` | Yes, after Stage 2 posture lands (spec 06). |
| 7 | Cloudflare token model | Two tokens (enforce + read-only audit); Buoy holds none (D-2026-08-27-03 stands). |
| 3 | TOR folded into ASN challenge rule | Fold (2 rules; fits the Free plan). |
| 4 | Host-scoped IP-list names | Accept and document the one-list-per-Free-account limit. |
| 8 | Small policy calls | (a) generic login error: yes. (b) `list_users` on `/wp/v2/users` for subscribers: no. (c) `fleet_command` leaves the shared event buffer: yes. |
