# DeadRamp Base

A walkable 3D twin of the FedRAMP Marketplace, generated from the
DeadRamp catalog: 674 vendor buildings and 781 service offerings laid
out on one spiral, in a single federal architectural language, that you
walk through in first person. It is a place, not a data viewer with
walls: movement, light, and scale are the interface, and the
architecture itself is the first read (who does what, at what tier, in
what state) before any sign is read.

> Clean-room model built from public FedRAMP Marketplace information,
> inspired by the vendor's public brand identity. Not affiliated with
> or endorsed by the vendor.

That framing is the label. Inside the experience it lives in one
place only: the Settings panel (the button beside the help button),
under "About this model"; it is not repeated on walls, panels,
cards, or signs. It is carried here as repository documentation.
DeadRamp Base is a clean-room rebuild by Frozen In Flames. Vendor names are used nominatively and factually, from the
public Marketplace record, to identify whose services are modeled.
Colour schemes are evocation only: no logos, logotypes, wordmarks,
brand fonts, mascots, or trade dress elements are reproduced.

The rendition principle, in one analogy: this is the generic medicine,
not the brand product. Same active ingredient (each service, its
function, tier, status, and data, modeled faithfully from the public
record, and proven equivalent by the fidelity tests), different label
and packaging (our federal rendition), and a label that states plainly
it is not the brand product.

## Live demonstration

- [DeadRamp Base](https://frozen-in-flames.github.io/deadramp-base/): the full environment, running in the browser, on desktop, mobile, and WebXR headsets.
- [Proof surface](https://frozen-in-flames.github.io/deadramp-base/proof.html) ([docs/PROOF.md](docs/PROOF.md)): what was checked, the commands and counts, and what is unverified, stated plainly.

## Phase status

| Phase | Scope | Status |
|---|---|---|
| 0 | Catalog exporter (registry to base-catalog.json) with fidelity tests | Implemented, verified |
| 1 | Spiral city exterior: districts, buildings, labels, picking, walking | Implemented, verified |
| 2 | Interiors: lobby and service rooms, in-room panels from real build data | Implemented, verified |
| 3 | WebXR: Quest Browser VR, controller locomotion, comfort settings | Implemented, released in v0.3.0 |
| 4 | Full archetype coverage, merge skybridges, platform deck, construction states | Implemented, released in v0.4.0 |
| 5 | Guided tours, multiplayer walkthroughs (WebRTC) | Planned, optional |

Stated plainly, so the twin never overstates the repo: the platform
layer deck is a Phase 4 item and shipped in v0.4.0. The registry itself
carries no platform field (the re-scoped platform entries are build-side
state in the DeadRamp repo), so Phase 1 renders exactly what the
registry holds. The brand research pass is complete as of v0.4.0: 600 of
674 vendors researched from citable public sources, with 74 held at the
neutral federal finish on the record. Per-phase verification for
Phases 3 and 4 is recorded in release-notes-v0.3.0.md,
release-notes-v0.4.0.md, and release-notes-v0.5.0.md.

## Interiors (Phase 2)

Every building can be entered: from its record card, or by walking to
its door and pressing E. Inside is the building-scale spiral from the
plan: a federal lobby (the vendor's record and a room directory),
then a ramp winding around a central core,
one offering room per floor, each floor's door rotated along the coil.
The lobby's EXIT door returns you to the boulevard at the building's
door. A single-offering building is a single coil: lobby plus one room.

Each of the 781 rooms is generated from the offering's real record in
the DeadRamp source repo, joined by the fork id in its Marketplace
URL to its entry in `groups/<group>/specs/specs.json`, plus its
group's merged build record (README title and summary, module
anatomy, CLI surface, HTTP operations and routes, control catalog
where the build carries one, test counts, and a SHA-256 manifest of
the build's source files). Inside the room: a service record panel
(the Marketplace record, verbatim), a functions and controls panel
(the record's claimed functions; the build's NIST SP 800-53 control
catalog where one exists, its module anatomy where none does), and a
terminal panel showing the reference build's own extracted surface,
labeled as the reference build's, never as the vendor's API. The two
offerings the DeadRamp build holds as unclassified (TERIDA CLASsoft,
USDA vGov) have rooms that show the record and say plainly there is
no build; nothing is invented to fill them.

Room archetypes follow the offering's function: operations center
(cybersecurity and operations functions, 130 rooms), laboratory (AI,
analytics, research, development tools, 254), meeting space
(collaboration and customer functions, 118), federal office (the
documented fallback, 233), ledger office (accounting, finance,
grants, 29), server hall (hosting, data, device management, 17).

Brand indoors follows the constitution, strengthened per Aries
(Nov 14, 2026): the lobby is the building's shared federal space with
brand accents; in the offering rooms the vendor's own colour scheme
leads (wall treatment, trim, glass, signage, accent light) inside the
federal grammar's structure and materials discipline. Researched
palettes only: a default-palette vendor's rooms wear the federal
finish, never invented colours. No logos, wordmarks, or trade dress
indoors either; the framing line is on every lobby wall.

An interior is built on entry for the current building only and
disposed on exit; the exterior is untouched (draw calls identical
before and after interior round trips, measured below). Interior
movement reuses the Phase 1 controls; collision is bounds only (the
ring and the current floor's chamber), documented in LAYOUT.md.

## Run it locally

The site is static (index.html plus modules, Three.js vendored under
vendor/). ES modules and the catalog fetch need an HTTP origin, so
serve the folder with any static server, for example:

```sh
cd deadramp-base
python3 -m http.server 8000
# then open http://localhost:8000/
```

Controls:

- Desktop: WASD or arrow keys to walk, mouse to look (click the world
  to lock the mouse), Shift to move fast. Click a building for its
  record.
- Touch: left thumb stick to walk, drag the right side to look, tap a
  building for its record.
- Everything is one spiral away: follow the boulevard out from the
  plaza, or drop into any district at its gate pylon.

## How to read the Base

Legibility comes from the architecture first:

- Function: each district ground carries its function colour family,
  and districts are the registry's (function, tier) pairs.
- Tier: the district gate pylon wears the tier colour (L1 bronze, L2
  silver, L3 gold, untiered slate).
- Status: certified buildings are finished and lit at dusk; pipeline
  buildings are weathered toward scaffold grey with dark windows;
  mixed vendors sit between. One vendor, TERIDA, whose only offering
  is unclassified in the DeadRamp build, is a surveyed empty lot with
  a marker, honestly not a building. (The other unclassified offering,
  USDA's vGov, is flagged as unclassified on its card; the USDA
  building stands for its classified offerings.)
- Brand: inside the federal grammar, a researched vendor's finish is
  tinted by its public palette (facade, trim, signage band, glass).
  See LAYOUT.md for the exact modulation.

Info cards show the public record plainly and completely: vendor,
product, service model, FedRAMP impact level, authorization status,
tier, and the Marketplace source link, exactly as the registry holds
them. The data rail is strict: the Base shows only what the public
record carries. No dollar amounts or any other facts are invented;
the source catalog holds none, and neither does the Base.

## Brand palettes

Every vendor in the catalog carries a palette (primary, secondary,
accent) and a source marker:

- researched: the vendor's brand colours are unambiguous public
  knowledge, seeded by exact registry vendor string in
  tools/export-catalog.js. 600 vendors are seeded today.
- default: the neutral federal finish (limestone, granite, bronze).
  74 vendors wear it today. A default is honest, not a gap to hide:
  no colour is ever presented as a vendor's brand unless it was
  researched. Info cards say which case applies, in plain language.

## Regenerate and test

The catalog is a snapshot, regenerated from the DeadRamp repo. Its
currency is explicit, not implied: `meta.currency` in
data/base-catalog.json records the source registry snapshot date
(2026-10-25 for the current 781-offering snapshot), and
tools/catalog-currency.js reports its age and whether it predates
a caller-supplied FedRAMP Marketplace "data last updated" date
(2026-12-23, observed on fedramp.gov/marketplace/products/ on
Dec 27, 2026: the snapshot is 59 days behind it and reads STALE).
Fidelity to the snapshot is tested; fidelity to the live
Marketplace requires a re-harvest and is not claimed.

```sh
node tools/export-catalog.js     # writes data/base-catalog.json
node tools/test-export.js        # fidelity tests (the equivalence proof)
node tools/catalog-currency.js --marketplace-updated 2026-12-23
                                 # snapshot age vs Marketplace update date
node verify/verify.js            # headless browser verification + screenshots
```

The fidelity tests assert numbers against the registry: 781 offerings,
674 vendors, 81 districts, every offering field verbatim, district
naming consistent with the deadramp groups tree, deterministic
byte-identical re-export, a mutation negative control (one flipped
field changes exactly one offering entry), and the brand palette
integrity rules (no dead seeds, defaults exactly the federal finish).
Phase 2 extends them to the interiors: 781 rooms, every room traced
exactly to its source spec entry, 101 build records whose titles and
summaries are verbatim from their group READMEs, all 854 manifest
entries matching their source files by size and SHA-256, build test
counts matching an independent recount (16,969), and a spec mutation
control (one flipped description changes exactly one room's one
field).

## Verification results (Phase 0 and 1, measured Nov 14, 2026)

- Exporter fidelity tests: 26 of 26 pass.
- Page load in headless Chrome: zero JavaScript errors, zero failed
  requests.
- The page's own rendered stats: 674 vendors rendered (673 buildings
  instanced plus 1 empty lot), 781 offerings indexed, 81 districts,
  471 lit-window instances, brand palettes 77 researched and 597
  default.
- Performance discipline: 18 draw calls and 48,242 triangles at spawn
  (11 draw calls in the district street view). Buildings, windows,
  trims, bands, and pylons are one InstancedMesh each; roads and
  district discs are one merged geometry each. (Frame rates measured
  in headless software rendering are not representative of device
  performance and are not claimed.)
- Pixel checks: spawn frame 53.7 percent non-background with 73
  distinct colours; district street frame 59.2 percent; overview
  frame 63.6 percent.
- Movement smoke test: forward input moved the camera 5.6 m in 1.2 s
  of wall time under headless throttling (walk speed is 14 m/s).
- Screenshots: verify/spawn.png, verify/district.png,
  verify/overview.png; full measurements in verify/results.json.

## Verification results (Phase 2, measured Nov 14, 2026)

- Exporter fidelity tests: 47 of 47 pass (26 Phase 0/1 plus 21 room
  and build-record tests).
- Interior round trips in the page: 18F (1 offering) built 1 room,
  Palo Alto Networks, Inc. (4) built 4, IBM (10, the largest building)
  built 10, each matching the catalog, and each interior fully
  disposed on exit.
- Exterior regression: draw calls at a fixed spawn viewpoint were 9
  before and 9 after the interior round trips (draw calls are
  frustum-dependent; the Phase 1 load-time figure at the default
  camera is 18).
- Largest building interior (IBM, 10 rooms): 19 draw calls and 4,932
  triangles in the spiral view (the richest viewpoint), 5 to 6 draw
  calls in lobby and single-room views. One merged static mesh per
  interior; panels and signs are individual textured planes.
- Room content match, string level: the sampled IBM room (GO.gov)
  matched its source spec verbatim on description and claimed
  functions; its build's CLI commands appear in the source
  `__main__.py`; sampled manifest hashes match the source files.
- Pixel checks from the screenshot bitmaps: lobby 86.8 percent
  non-background, spiral 97.5 percent, archetype room views 88.5 to
  91.3 percent. Zero JavaScript errors across the whole run.
- Screenshots: verify/interior-lobby.png, verify/interior-spiral.png,
  verify/interior-room-*.png (one per archetype; every IBM room was
  rendered and pixel-checked during the run, with the per-room
  fractions recorded in verify/results.json, phase2).

## NIST conformance

The Base is developed under the secure development practices of NIST
SP 800-218, and its control posture is recorded in a tailored
SP 800-53 control matrix at [docs/NIST-CONFORMANCE.md](docs/NIST-CONFORMANCE.md):
the Low baseline, assessed control by control against the concrete
facts of a static, client-side-only application with no server, no
accounts, and no data collection. The matrix states which controls the
build satisfies, which are inherited from the hosting platform, which
are partially satisfied, and which do not apply, with the evidence for
each, and it names the controls the present hosting arrangement cannot
satisfy (custom security headers among them) together with the hosting
change that would satisfy them. One of its controls is implemented in
the application itself: every executable bundle file is verified
against the SHA-256 hash recorded for it in the catalog before it is
permitted to run, and a mismatch refuses the launch. DeadRamp Base is
not a federal information system and claims no FedRAMP authorization;
the matrix says so, in terms, in its own statement of status.

## Layout

The layout mathematics (spiral law, constants, placement rules,
determinism) and the federal grammar with its brand modulation are
documented in LAYOUT.md.

## License

Apache-2.0. See LICENSE. Three.js is vendored under vendor/ and is
MIT licensed (see the header in vendor/three.module.js).
