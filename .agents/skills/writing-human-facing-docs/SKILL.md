---
name: writing-human-facing-docs
description: >-
  Use when writing or changing human-facing docs or web pages (`docs/**`, the docs
  site, README): plain-English voice, word swaps, content generated from source,
  page structure and visual craft, and the light and dark screenshot check.
---

# Writing Human-Facing Docs

Covers docs and web pages that people read. The plain-English rule in [AGENTS.md](../../../AGENTS.md#communication--design-docs) applies; PRs, reviews and design docs may still cite `file:line` as evidence.

## Audience and voice

- Overview pages stay at the top level; readers drill down for implementation detail.
- Never mention retired features (such as Tier 3) or experimental branches.

## Word swaps

| Say this                        | Not this                           |
| :------------------------------ | :--------------------------------- |
| VM snapshot (on overview pages) | KVM snapshot                       |
| Write proof-of-concepts         | Write TypeScript proofs            |
| Normal request, clean page load | clean twin                         |
| Dropped automatically           | dropped at `$0` (never write `$0`) |
| Without seeing earlier AI notes | blinded                            |
| Reviews intended auth policy    | blinded source check (no 403)      |

Never use internal shorthand: `egress`, `taint`, `abstain`, `R3-05`, `close drain`, `span verifier`, `burn-rate sizer`, `K6`, `B1–B11`, or internal enum names (`permanently_unforkable`, `notCovered`, `served_only`).

## Evergreen and generated

- No `src/...:line` anchors and no commit SHAs.
- Generate anything that changes often from its source with `npm run docs:build` (`scripts/build-docs.mts`): SDK methods, mints and guides, reviewer prompts, supported languages, offline mock coverage (from `docs/emulate-compat.md`), vulnerability variants, the tenets and Harness Laws (from `AGENTS.md` and `.agents/rules/harness-design-laws.md`), and what the setup pages say about the CLI (`scripts/lib/docs-cli-facts.mts`).
- Edit `docs/guide/content/*.md`, never the generated pages or `data/generated.json` in `docs/guide/`; rebuild and commit both together.
- Keep no separate `.md` copy unless that Markdown compiles into the HTML.

## Structure and visual craft

- **Overview page order:** the problem and the core split in brief, one contained-boundary diagram, a short "Life of a Scan", then concrete walkthroughs.
- **Diagrams:** at most 1–2 short lines per box. Show containment by nesting, never with a separate box for something absent ("No network").
- **Headings:** unnumbered titles (no "DOC 01"), and table-of-contents entries of 2–3 words on one line.
- **Layout:** hairline-separated rows instead of stacked cards, hovercards instead of modals, and prompts formatted for reading instead of a monospace wall.
- **Motion:** instant hash navigation (`scroll-behavior: auto`), and View Transitions (`document.startViewTransition`) from a card to its detail view.

## Before shipping

1. `node scripts/check-no-oss-vuln-leaks.mts` reports 0 hits; use generic synthetic app names only.
2. No internal repo paths, commit SHAs or `$0` appear in the published pages.
3. Preview with `npm run docs:dev` (`scripts/docs-dev.mts`, this machine only, with a comment queue at `/review`), and look at headless Chromium screenshots in **both** light and dark mode. Check for leaked theme variables, overlapping buttons, broken inline code and clipped layouts.
