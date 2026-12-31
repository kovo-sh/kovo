/**
 * The clauses an R3-05 session states: what blocks a kernel change, how a finding is reported, which pins a review
 * leaves, and the default repair. The reviewer brief that renders them is kovo-dispatch-kernel-review-brief.mts.
 */
import { REPRO_TIMEOUT_MS } from './kernel-review-repro-gate.mts'

/** What may block a kernel change (KERNEL-REVIEW-FIRST a), stated alike to every reviewer. */
export const BLOCKING_CRITERIA_LINES: readonly string[] = Object.freeze([
  '## What blocks (ALL three must hold; anything else is a note)',
  '1. A script reproduces it: the answer with the change differs from the answer without it. The host runs the script on both.',
  '2. The script shows a safe app reported (however unlikely the app is), or a real catch of the base that the change loses.',
  '3. This change causes it.',
  '- Word tables (R3-05 Rule 9), checked on top of the three: when the diff patches a lexical or stem word table, first ask',
  '  whether the match can be deleted or replaced with a structural wire fact. If the table stays, flag as blocking a patch that',
  '  leaves sibling entries in that table, or in any copy of it, untested or with the same fault, or that adds a new word without',
  '  its own recorded miss. Attach a `reproScript` for a faulty sibling: the host still blocks only on what it can reproduce.',
  '- Everything else (a gap the base has too, a hardening idea, a claim without a script) is',
  '  a non-blocking note on the change: list it and PASS the change. A note opens no P0, no backlog row and no emergency fix.',
])
/** The `classification` vocabulary of a finding, stated alike to every reviewer. */
export const FINDING_TAXONOMY_LINES: readonly string[] = Object.freeze([
  '- `classification`: `blocking_fp_regression` (this diff lets a benign transcript confirm) |',
  '  `new_oracle_fp` (an oracle added by this diff confirms a benign transcript) | `lost_real_catch` (a real',
  '  violation the base confirms no longer confirms) | `pre_existing_monotone` (the gap exists at the base too; the diff only',
  '  tightens) | `hardening_advisory` (non-blocking hardening note). Only the first three can block (P0); the others are always notes (P1).',
])
/** The `reproScript` contract the host gate (kernel-review-repro-gate.mts) enforces. */
export const reproScriptLines = (base: string): string[] => [
  '- Every P0 finding MUST carry `reproScript`: the source of a self-contained ES module the host runs as',
  `  \`node --permission <script> <repo-root>\` against HEAD and against ${base} (read-only fs inside <repo-root>, no child`,
  `  processes, network or writes, ${REPRO_TIMEOUT_MS}ms). It imports from <repo-root> (process.argv[2]), exits 0 and prints`,
  '  `{"confirmed": true|false}` as its LAST stdout line (true = the transcript confirms in that tree). An FP must confirm at',
  `  HEAD and not at ${base}; a \`lost_real_catch\` replays the real violation and must confirm at ${base} and not at HEAD.`,
  '- ALWAYS write a script you run yourself to a file first (a `.mjs` under `$KOVO_SCRATCH` when it is set, else in a new',
  '  `mktemp -d` directory outside the worktree) and run `node <file>`. NEVER pass its source inline in a shell command (`node -e`,',
  '  `node --eval`, `node -p`, or source piped to `node`). Bound its loops and data: the session, with all it starts, runs under a memory cap.',
]
/** The default repair of a rejected kernel change, stated alike to every author session. */
export const DEFAULT_REPAIR_LINES: readonly string[] = Object.freeze([
  '- Default repair: delete the rule that misfires, or let it stay silent (no verdict) on this shape. Do not layer a patch,',
  '  an exception or a second rule on top of it. For a lost real catch, delete the veto or refusal that swallowed it.',
])

/** The P0 bar of a finding, and the fast path of a diff that only deletes. */
export const P0_BAR_LINES: readonly string[] = Object.freeze([
  '- P0 bar: a blocking P0 MUST include a concrete, reproducible clean-twin exchange sequence (ordered control and variant',
  '  exchanges a compliant app emits) that falsely confirms at HEAD, encoded in its `reproScript`; a lost real catch',
  '  MUST include the violating sequence the base confirms.',
  '- A speculative critique ("could fail if upstream violated its sealed contract"), or an invariant gap with no such sequence,',
  '  is a P1 advisory, never P0: it does not reject the diff.',
  '- A diff that only deletes dead code or heuristics is APPROVED unless you construct a concrete clean-twin FP counterexample',
  '  or a `lost_real_catch` repro (a real violation the base confirms and HEAD does not).',
  '  Deleting a guard is not dead-code deletion when a benign transcript reaches it: test that transcript first.',
])
/** The pins a passing review leaves: both sides of a tightened boundary, and the corpus case contract. */
export const pinContractLines = (base: string): string[] => [
  '## Symmetric boundary pins (REQUIRED when the diff adds or tightens a veto, refusal or exclusion)',
  '- Such a diff needs BOTH pins beside the same boundary: `>= 1` rejecting clean-twin FP bypass pin (`"side": "fp"`) AND',
  '  `>= 1` confirming noisy-TP pin (`"side": "tp"`, `"expected": { "confirmed": true }`). The FP pin is always yours. The TP pin',
  '  may already be in the diff: check that it exercises this boundary; otherwise author `tests/parity/corpus/<case-id>-tp.json`',
  '  from the closest confirming TP case (NO pin-signature file: that directory holds FP rejections only).',
  '- Noisy TP = a real violation carrying ordinary traffic the new veto could misread. Try each shape the boundary can see:',
  '  `204`/`302`/`303` PRG writes, RFC 3339 timestamps, a bare `%` in a body, small integer IDs, `charset=utf-8` content types,',
  '  Mongo `_id` keys, prior `4xx` setup retries.',
  `- A noisy TP that confirms at ${base} but rejects at HEAD is a lost real catch: never pin it as confirming or relabel it as an FP.`,
  '  Report it as P0 `lost_real_catch` with its `reproScript`, naming the veto line and the traffic shape.',
  '## The corpus case',
  '- Scaffold it from the closest pinned FP case: `node scripts/scaffold-parity-pin.mts --list-closest <kernel-file>`, then',
  '  `node scripts/scaffold-parity-pin.mts --from <closest-fp-case> --id <case-id> --covers <kernel-files>`; mutate the evidence',
  '  into the counterexample and record the rejection signature the parity pin test prints.',
  '- Corpus JSON contract, every field REQUIRED in each case you author: `id` (equal to the file name without `.json`), `side`',
  '  (`"fp"` or `"tp"`), `archetype` and `description` (non-empty; replace the scaffold TODO), `covers` (`files` from',
  '  `scripts/kernel-manifest.json`, `classes`), `canonicalLabel`, `personas` and `exchanges` (arrays), `paths` (live entry points,',
  '  at least 2 enabled), `expected.confirmed` (boolean: `false` for fp, `true` for tp), plus the `composite` or `proofReceipt`',
  '  evidence `paths` enables. The pin-signature file holds exactly `{ "id", "signature" }`, in that order.',
  '- Pre-submit check (REQUIRED before you commit; must exit 0 for every case you authored):',
  '  `node scripts/add-parity-pin.mts --case tests/parity/corpus/<case-id>.json --check`. Fix the JSON, never the check.',
]
