# DeadRamp Base: proof surface

Technical record of what was checked, how, and what was not checked.
No claim on this page goes beyond the checks named under it.
Last run: Dec 27, 2026, against v0.6.0 (commit 5e948da) plus this page.

Live page: https://frozen-in-flames.github.io/deadramp-base/
Proof page (same content, HTML): https://frozen-in-flames.github.io/deadramp-base/proof.html

## Verified Dec 27, 2026

Commands run from the repository root, Node v24.22.1:

```sh
node tools/test-export.js      # 100 PASS, exit 0, "ALL TESTS PASSED"
node tools/ci-static-check.js  # 9 PASS, exit 0, "ALL STATIC CHECKS PASSED"
node tools/catalog-currency.js --as-of 2026-12-27 --marketplace-updated 2026-12-23  # 8 PASS, reports STALE
curl -sI https://frozen-in-flames.github.io/deadramp-base/   # HTTP 200
```

What those 107 checks establish:

- Catalog fidelity against the DeadRamp registry: 781 offerings,
  674 vendors, 81 districts; every offering field matches the
  registry verbatim (0 mismatched fields); every registry index
  present exactly once; re-export is byte-identical (deterministic).
- Negative controls: mutating one spec field changes exactly one
  room's one field; mutating one offering field changes exactly one
  vendor entry; with union/platform sources removed, merges and
  platform entries go to zero rather than being fabricated.
- Rooms and builds: 781 rooms traced to source spec entries; 101
  build records; all 854 manifest entries match source files by
  size and SHA-256; build test counts match an independent recount
  (16,969).
- Brand palettes: 600 researched palettes equal the seed table size,
  74 vendors on the neutral federal finish, no dead seeds, no
  invented brand colours for default vendors.
- Static load: catalog parses with stated counts, index.html
  references js/main.js, js/main.js parses.
- The GitHub Pages URL answered HTTP 200 on Dec 27, 2026. That
  establishes the page is served; it does not by itself establish
  in-browser rendering on that date.

## Verified earlier, recorded in this repository

These were not re-run on Dec 27, 2026. The records are in `verify/`
(screenshots and results JSON) and the release notes:

- Headless Chrome runs (Nov 14-16, 2026): zero JavaScript errors,
  interior round trips built and disposed the catalogued room
  counts, pixel checks on spawn/district/overview/interior frames,
  movement smoke test. See README "Verification results" and
  `verify/results.json`.
- Launch, walk, platform, accessibility, and XR suites:
  `verify/verify-launch.js`, `verify/verify-walk.js`,
  `verify/verify-platform.js`, `verify/verify-a11y.js`,
  `verify/verify-xr.js`, with results in `verify/results-*.json`.
  The XR suite is a headless check, not an on-device session.

## Unverified

- On-device WebXR: no Quest 2 (or other headset) session check is
  recorded. docs/BASE-PLAN.md names this as the one open on-device
  verification; release-notes-v0.5.0.md records the Quest 2 pass and
  iPhone VoiceOver check as still to be run by the owner.
- Device frame rates and load times: headless software-rendering
  numbers are recorded in the README as not representative of device
  performance and are not claimed.
- Catalog currency: STALE, labeled. `meta.currency` dates the
  source registry snapshot 2026-10-25 (781 offerings, 674 vendors,
  81 districts). FedRAMP's products page stated "Marketplace data
  last updated Wed Dec 23, 2026" when checked Dec 27, 2026, so the
  snapshot is 59 days behind the Marketplace and 63 days old.
  tools/catalog-currency.js reports this (8 checks pass; --strict
  exits 1 while stale). Fidelity to the snapshot is tested;
  fidelity to the live Marketplace is not claimed and requires a
  re-harvest of the registry, which was not done in this check.
- Phase 5 (guided tours, multiplayer walkthroughs): planned,
  optional, not built.
- FedRAMP authorization: not claimed. This is a clean-room model
  built from public Marketplace information, not affiliated with or
  endorsed by any vendor modeled in it. See docs/NIST-CONFORMANCE.md
  for the control matrix and its stated limits, including the
  response-header limits of the current hosting.

## Reproduce

```sh
git clone https://github.com/Frozen-In-Flames/deadramp-base
git clone https://github.com/Frozen-In-Flames/deadramp ~/workspace/deadramp
cd deadramp-base
node tools/test-export.js
node tools/ci-static-check.js
python3 -m http.server 8000   # then open http://localhost:8000/
```

The exporter test reads the DeadRamp registry from
`~/workspace/deadramp` (the same layout CI uses).
