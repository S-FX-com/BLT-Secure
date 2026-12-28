# 11 — wp.org checksum verification + stat-only file-change monitor

**Status: code complete 2026-12-28** (branch `sfx/spec11-checksums-filemon`). Staging smoke items are in
`tasks/todo.md` under Phase 8 → 11.

Built as specified, with these deviations:
- **Themes are not checksum-verified.** wordpress.org publishes no checksum endpoint for themes
  (`downloads.wordpress.org/plugin-checksums/` only), so themes keep the baseline path with `trust: first_seen`.
- **wp.org verification is not only on first sight.** A `first_seen` baseline is re-verified on later scans
  when the fetch budget allows (so a site whose first scan ran offline still gets checked), and a local
  change that makes a plugin match the wp.org release exactly (reinstall over FTP, pristine files restored)
  is adopted as the new baseline with `trust: wporg_checksums` instead of being flagged as drift.
- **The monitor tracks code files only**, everywhere (PHP extensions + `.htaccess`/`.user.ini`/`php.ini`/
  `web.config`), rather than every file under wp-content: media and assets cannot execute, and this keeps a
  30k-file site's snapshots at a few hundred KB spread over one option per plugin/theme directory.
- **New files inside a plugin/theme are one aggregated finding per directory**, and are not reported at all
  when the baseline module's update-event log shows WordPress updated that plugin/theme since the last pass.
  Root-level, wp-content-level, drop-in and uploads findings are per file.

## 11a — wp.org plugin checksums (replaces trust-on-first-use)
The baseline monitor hashes whatever is on disk the first time it sees an extension, so a site that is already
infected baselines the infection. For plugins hosted on wordpress.org, verify against
`https://downloads.wordpress.org/plugin-checksums/{slug}/{version}.json` (verify the endpoint shape when
building). Cron/AJAX only, ≤5 fetches per scan (the existing budget), cache results per slug+version,
**fail soft** (404 = not on wp.org → keep baseline-only; network error = skip, no finding). Mismatch → the
existing `drift` finding kind with `source: wporg`. Non-wp.org and premium plugins keep the baseline path;
mark their baseline `trust: first_seen` (already stored). Themes: same idea if a checksum endpoint exists.

## 11b — Stat-only file-change monitor
Hashing is too slow for shared hosting on every tick. Instead keep `path → (size, mtime)` for `wp-content`
(excluding caches/uploads media) and the ABSPATH root, one non-autoloaded option per top-level directory,
refreshed by a cron tick that does `stat()` only and respects a time budget (resume from a saved cursor).
Alert on: a new `*.php`/`.htaccess`/`.user.ini`/drop-in (`db.php`, `object-cache.php`, `advanced-cache.php`),
PHP with an mtime newer than the last scan under uploads, and mtime moving backwards (timestomping).
Content-hash only the changed set, then run it through the malware scanner. Honour the scan whitelist;
reuse `Blt_Secure_Scan_Whitelist::fingerprint('filemon', …)`.

## Done when
A modified file in a wp.org plugin is flagged even on a site that was infected before BLT Secure was
installed; a dropped `db.php` raises a finding within one tick; a 30k-file site finishes across ticks without
hitting `max_execution_time`.
