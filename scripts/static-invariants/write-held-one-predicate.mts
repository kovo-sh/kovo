/**
 * R3-05 (`QA-WRITE-HELD-WINDOW-END-20261227`): every kernel write-readback credit routes through the ONE shared write-held
 * module (`src/server/kernel/support/write-held.ts`), so one readback that shows a value never credits an effect a later
 * read contradicts. The judges are discovered structurally (`../lib/kernel-judges.mts`), never by a list of files:
 *   - EACH judge that evaluates a write between two readbacks (`kernelJudges`), and
 *   - EACH exported kernel function, whatever its name, whose own code credits a readback after a write
 *     (`readbackCredits`: `verifyCountDose`, `findVerifiedRepeatedTransition`, `webhookReadbackBound`, ..)
 * must reach a call of a value-imported entry of that module. A sibling judge's call in the same file never counts, and
 * finding no judge at all is itself a finding. The two scans of the module (`writeHeld`, `confirmReadbackEffect`) share one
 * window scan, and no other file asserts a value into the branded `ConfirmedReadbackEffect`.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { KERNEL, kernelJudges, predicateMisses, readbackCredits } from '../lib/kernel-judges.mts'

const PREDICATE = 'src/server/kernel/support/write-held.ts'
const DELEGATES = ['transcriptWriteHeld', 'protocolStateWriteHeld'] as const
const CONFIRM = 'confirmReadbackEffect'
const CONFIRMED = 'ConfirmedReadbackEffect'
const WINDOW_SCAN = 'heldToWindowEnd'
const ENTRIES: ReadonlySet<string> = new Set(['writeHeld', CONFIRM, ...DELEGATES])
const PREFIXES = ['evaluate', 'adapt', 'assess'] as const
/** A delete is held by the sibling predicate (`delete-held-one-predicate` judges those calls). */
const DELETE_PREDICATE = 'src/server/kernel/support/delete-held.ts'
const DELETE_ENTRIES: ReadonlySet<string> = new Set([
  'deleteHeld',
  'transcriptDeleteHeld',
  'protocolStateDeleteHeld',
])

/**
 * Functions the name-free discovery finds that do not route through the predicate yet. Shrink-only: a routed or removed
 * one is reported as stale, and a new judge never joins.
 */
const UNROUTED: ReadonlySet<string> = new Set([
  'src/server/kernel/invariants/crypto-forgery.ts: hasBracketingBaselineDelta',
  'src/server/kernel/invariants/crypto-forgery.ts: isBoundReadbackDelta',
  'src/server/kernel/invariants/crypto-forgery.ts: preProbeBaselineFingerprints',
  'src/server/kernel/invariants/oracle-invariants-6.ts: assessBusinessLogicImpact',
  'src/server/kernel/invariants/state-witness.ts: evaluateStateWitnessInvariant',
  'src/server/kernel/invariants/state-witness.ts: selectVerifiedPostMutationReadback',
  'src/server/kernel/receipts/proof-receipt-5.ts: verifyConservedBalanceReceipt',
])

/** The top-level functions of the predicate module that call the one window scan. */
function scanners(sf: ts.SourceFile): ReadonlySet<string> {
  const out = new Set<string>()
  for (const s of sf.statements) {
    if (!ts.isFunctionDeclaration(s) || !s.name) continue
    const name = s.name.text
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression))
        if (n.expression.text === WINDOW_SCAN) out.add(name)
      ts.forEachChild(n, visit)
    }
    visit(s)
  }
  return out
}

/** `sf` asserts a value into the branded result type. */
function forgesConfirmed(sf: ts.SourceFile): boolean {
  let forged = false
  const namesIt = (n: ts.Node): boolean =>
    (ts.isIdentifier(n) && n.text === CONFIRMED) || (ts.forEachChild(n, namesIt) ?? false)
  const visit = (n: ts.Node): void => {
    if ((ts.isAsExpression(n) || ts.isTypeAssertionExpression(n)) && namesIt(n.type)) forged = true
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return forged
}

function check(ctx: RepoInvariantContext): string[] {
  const out = predicateMisses(ctx, PREDICATE, 'writeHeld', DELEGATES)
  if (ctx.exists(PREDICATE)) {
    const scanning = scanners(ctx.sourceFile(PREDICATE))
    for (const name of ['writeHeld', CONFIRM])
      if (!scanning.has(name)) out.push(`${PREDICATE}: ${name} must call ${WINDOW_SCAN}`)
  }
  for (const rel of ctx.files(KERNEL))
    if (rel.endsWith('.ts') && rel !== PREDICATE && forgesConfirmed(ctx.sourceFile(rel)))
      out.push(`${rel}: asserts a ${CONFIRMED}; only ${CONFIRM} (${PREDICATE}) makes one`)
  const skip = new Set([PREDICATE])
  const found = new Set<string>()
  const unrouted = new Set<string>()
  for (const judge of kernelJudges(ctx, PREFIXES, skip)) {
    const routed = judge.calls(PREDICATE, ENTRIES)
    if (!routed && !judge.creditsWindow) continue
    const key = `${judge.rel}: ${judge.name}`
    found.add(key)
    if (!routed) unrouted.add(key)
  }
  const discovered = found.size
  for (const judge of readbackCredits(ctx, skip)) {
    if (judge.calls(PREDICATE, ENTRIES) || judge.calls(DELETE_PREDICATE, DELETE_ENTRIES)) continue
    unrouted.add(`${judge.rel}: ${judge.name}`)
  }
  for (const key of unrouted)
    if (!UNROUTED.has(key))
      out.push(
        `${key} credits a write readback without calling writeHeld or ${CONFIRM} (${PREDICATE})`,
      )
  for (const key of UNROUTED)
    if (!unrouted.has(key) && ctx.exists(key.slice(0, key.indexOf(':'))))
      out.push(`${key} is routed or gone: drop its stale UNROUTED entry`)
  if (discovered === 0)
    out.push(`${KERNEL} has no write-readback judge: the discovery of this rule is broken`)
  return out
}

const PREDICATE_SRC =
  'const heldToWindowEnd = (read, w) => w.round.every(x => x === read || w.holds(x))\n' +
  'export function writeHeld(c) { return heldToWindowEnd(c.readback, c) }\n' +
  'export function confirmReadbackEffect(e) { return heldToWindowEnd(e.read, e) ? e : null }\n' +
  'export function transcriptWriteHeld(c) { return writeHeld(c) }\n' +
  'export function protocolStateWriteHeld(c) { return writeHeld(c) }\n'
const ORACLES = `${KERNEL}/oracles`
const TWO_JUDGES = `${ORACLES}/two-judges.ts`
const STEP_UP = `${ORACLES}/step-up.ts`
const DOSE = `${KERNEL}/causal/dose.ts`
const FORGER = `${KERNEL}/causal/forger.ts`
const DOSE_HELD = 'confirmReadbackEffect({ read: w.readback, round: w.round })'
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
  // A leaf helper no judge prefix names: it credits the counter one readback shows after the doses.
  [DOSE]:
    "import { confirmReadbackEffect } from '../support/write-held.ts'\n" +
    'const countAt = (view, arm) => view.responseJson(arm).count\n' +
    'export function verifyDose(view, w) {\n' +
    '  if (!evaluateObligationTree(w.doses, view).ok) return false\n' +
    '  const moved = countAt(view, w.readback) - countAt(view, w.baseline)\n' +
    `  return moved === w.doses.length && ${DOSE_HELD} !== null\n` +
    '}\n',
  // Compares two browser state digests: no wire write is accepted, so no write-readback credit.
  [`${ORACLES}/digests.ts`]:
    'export const evaluateDigests = i => i.beforeReadback.digest !== i.afterReadback.digest\n',
}

export const invariant: RepoInvariant = {
  id: 'write-held-one-predicate',
  description:
    'every kernel write-readback judge itself calls the one shared write-held window check',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      // The second judge credits its one readback and never asks whether the value held; its sibling still does.
      [TWO_JUDGES]: CLEAN[TWO_JUDGES]!.replace(SECOND_HELD, 'claimOf(i).length > 0 && i.second'),
      // A step-up judge over `beforeStateReadback` / `afterStateReadback` that never asks either.
      [STEP_UP]: CLEAN[STEP_UP]!.replace(STEP_UP_HELD, 'claim.before.active === true'),
      // The dose helper credits its one readback; its name says nothing of a judge.
      [DOSE]: CLEAN[DOSE]!.replace(DOSE_HELD, 'w.readback'),
      // A bare read asserted into the confirmed type.
      [FORGER]: 'export const forge = read => ({ read }) as ConfirmedReadbackEffect<Step>\n',
    },
  },
}
