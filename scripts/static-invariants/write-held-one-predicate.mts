/**
 * R3-05 (`QA-WRITE-HELD-WINDOW-END-20261227`): every kernel write-readback credit routes through the ONE shared write-held
 * predicate (`src/server/kernel/support/write-held.ts`), so one readback that shows a value never credits a write a later
 * owner read contradicts. The judges are discovered structurally (`../lib/kernel-judges.mts`), never listed: EACH one that
 * evaluates a write between two readbacks must reach a call of a value-imported `writeHeld`, `transcriptWriteHeld` or
 * `protocolStateWriteHeld`. A sibling judge's call in the same file never counts, and finding no judge at all is itself a
 * finding. The module exports `writeHeld`, and both entries call it (one judge, never two copies).
 */
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { KERNEL, kernelJudges, predicateMisses } from '../lib/kernel-judges.mts'

const PREDICATE = 'src/server/kernel/support/write-held.ts'
const DELEGATES = ['transcriptWriteHeld', 'protocolStateWriteHeld'] as const
const ENTRIES: ReadonlySet<string> = new Set(['writeHeld', ...DELEGATES])
const PREFIXES = ['evaluate', 'adapt', 'assess'] as const

function check(ctx: RepoInvariantContext): string[] {
  const out = predicateMisses(ctx, PREDICATE, 'writeHeld', DELEGATES)
  let discovered = 0
  for (const judge of kernelJudges(ctx, PREFIXES, new Set([PREDICATE]))) {
    const routed = judge.calls(PREDICATE, ENTRIES)
    if (!routed && !judge.creditsWindow) continue
    discovered += 1
    if (!routed)
      out.push(
        `${judge.rel}: ${judge.name} credits a write readback without calling writeHeld (${PREDICATE})`,
      )
  }
  if (discovered === 0)
    out.push(`${KERNEL} has no write-readback judge: the discovery of this rule is broken`)
  return out
}

const PREDICATE_SRC =
  'export function writeHeld(c) { return true }\n' +
  'export function transcriptWriteHeld(c) { return writeHeld(c) }\n' +
  'export function protocolStateWriteHeld(c) { return writeHeld(c) }\n'
const ORACLES = `${KERNEL}/oracles`
const TWO_JUDGES = `${ORACLES}/two-judges.ts`
const STEP_UP = `${ORACLES}/step-up.ts`
const SECOND_HELD = 'protocolStateWriteHeld(claimOf(i)) && i.second'
const STEP_UP_HELD = 'protocolStateWriteHeld(claim)'
const CLEAN: Record<string, string> = {
  [PREDICATE]: PREDICATE_SRC,
  // Two judges over one shared claim helper, behind a dispatcher that holds no credit of its own.
  [TWO_JUDGES]:
    "import { protocolStateWriteHeld } from '../support/write-held.ts'\n" +
    'const claimOf = i => writeAccepted(i.probe) && [i.beforeReadback, i.afterReadback, i.transcript]\n' +
    'export function evaluateFirst(i) { return protocolStateWriteHeld(claimOf(i)) }\n' +
    `export function evaluateSecond(i) { return ${SECOND_HELD} }\n` +
    'export function evaluateEither(i) {\n' +
    "  switch (i.kind) { case 'first': return evaluateFirst(i); default: return evaluateSecond(i) }\n" +
    '}\n',
  // The predicate call sits in a same-file helper of a fact-graph judge.
  [`${ORACLES}/one-judge.ts`]:
    "import { transcriptWriteHeld as held } from '../support/write-held.ts'\n" +
    'const isRead = (g, d) => [d.baselineReadId, d.readbackId].every(id => g.get(id).isReadOperation)\n' +
    'const shown = (g, d) => g.get(d.readbackId).responseJson.value === d.marker && held(d)\n' +
    'export const evaluateMarker = i => isRead(i.graph, i.durable) && shown(i.graph, i.durable)\n',
  [STEP_UP]:
    "import { protocolStateWriteHeld } from '../support/write-held.ts'\n" +
    'export function evaluateFactorBypass(i) {\n' +
    '  if (!isMutating(i.factorlessProbe)) return false\n' +
    '  const claim = { before: i.beforeStateReadback, readback: i.afterStateReadback }\n' +
    `  return claim.readback.active === false && ${STEP_UP_HELD}\n` +
    '}\n',
  // Compares two browser state digests: no wire write is accepted, so no write-readback credit.
  [`${ORACLES}/digests.ts`]:
    'export const evaluateDigests = i => i.beforeReadback.digest !== i.afterReadback.digest\n',
}

export const invariant: RepoInvariant = {
  id: 'write-held-one-predicate',
  description: 'every kernel write-readback judge itself calls the one shared writeHeld predicate',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      // The second judge credits its one readback and never asks whether the value held; its sibling still does.
      [TWO_JUDGES]: CLEAN[TWO_JUDGES]!.replace(SECOND_HELD, 'claimOf(i).length > 0 && i.second'),
      // A step-up judge over `beforeStateReadback` / `afterStateReadback` that never asks either.
      [STEP_UP]: CLEAN[STEP_UP]!.replace(STEP_UP_HELD, 'claim.before.active === true'),
    },
  },
}
