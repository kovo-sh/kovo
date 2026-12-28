/**
 * R3-05 (`c60-6dbc86ae99`, `c60-457e81e305`, `c60-df78002554`): every kernel delete-effect credit routes through the ONE
 * shared delete-held predicate (`src/server/kernel/support/delete-held.ts`), so a single transient owner `404` never
 * credits a delete a later sealed owner read contradicts. The judges are discovered structurally
 * (`../lib/kernel-judges.mts`), never listed. EACH one that evaluates a write between two readbacks and reads the later
 * one as gone (`outcomeIsNotFound`, a typed `not_found`, a `404` / `410`):
 *   - reaches a call of a value-imported `deleteHeld`, `transcriptDeleteHeld` or `protocolStateDeleteHeld` itself;
 *   - sits in a file with no ad-hoc `404` / `410` status literal: gone-ness is judged by the typed outcome fold or the
 *     shared predicate, never a hand-rolled status compare beside it.
 * Finding no judge at all is itself a finding. The module exports `deleteHeld`, and both entries call it.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { KERNEL, kernelJudges, predicateMisses } from '../lib/kernel-judges.mts'

const PREDICATE = 'src/server/kernel/support/delete-held.ts'
const DELEGATES = ['transcriptDeleteHeld', 'protocolStateDeleteHeld'] as const
const ENTRIES: ReadonlySet<string> = new Set(['deleteHeld', ...DELEGATES])
/** `judge*` too: the causal evaluator's twin delete is judged in a module of its own (`judgeTwinDelete`). */
const PREFIXES = ['evaluate', 'adapt', 'assess', 'judge'] as const
/** RFC 9110 not-found / gone statuses: only the shared predicate (or the typed fold) reads them. */
const GONE_STATUSES: ReadonlySet<number> = new Set([404, 410])

/** Every `404` / `410` numeric literal site of `sf`. */
function goneLiterals(sf: ts.SourceFile): string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isNumericLiteral(n) && GONE_STATUSES.has(Number(n.text)))
      out.push(`${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1} ${n.text}`)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out = predicateMisses(ctx, PREDICATE, 'deleteHeld', DELEGATES)
  const files = new Set<string>()
  for (const judge of kernelJudges(ctx, PREFIXES, new Set([PREDICATE]))) {
    const routed = judge.calls(PREDICATE, ENTRIES)
    if (!routed && !(judge.creditsWindow && judge.readsAfterGone)) continue
    files.add(judge.rel)
    if (!routed)
      out.push(
        `${judge.rel}: ${judge.name} credits a delete without calling deleteHeld (${PREDICATE})`,
      )
  }
  if (files.size === 0)
    out.push(`${KERNEL} has no delete-readback judge: the discovery of this rule is broken`)
  for (const rel of files)
    for (const site of goneLiterals(ctx.sourceFile(rel)))
      out.push(`${rel}:${site} is an ad-hoc gone-status literal: judge deletion through deleteHeld`)
  return out
}

const PREDICATE_SRC =
  'export function deleteHeld(w, t, o) { return true }\n' +
  'export function transcriptDeleteHeld(xs, r) { return deleteHeld(xs, r, r) }\n' +
  'export function protocolStateDeleteHeld(c) { return deleteHeld(c) }\n'
const TWIN = `${KERNEL}/causal/twin-delete.ts`
const REFUSED = `${KERNEL}/oracles/refused-delete.ts`
const STEP_UP = `${KERNEL}/oracles/step-up.ts`
const STEP_UP_HELD = 'protocolStateDeleteHeld(claim)'
const CLEAN: Record<string, string> = {
  [PREDICATE]: PREDICATE_SRC,
  // An obligation-tree round, a fact-graph round and a protocol-state round: one judge of each shape.
  [TWIN]:
    "import { deleteHeld } from '../support/delete-held.ts'\n" +
    'export function judgeTwin(p, e) {\n' +
    '  const arms = { baseline: e.ownerBefore, write: e.probe, readback: e.ownerAfter }\n' +
    '  if (!evaluateObligationTree(DELETE_ROUND, p, { arms })) return false\n' +
    "  return outcomeAdmits(fold(e.ownerAfter), 'not_found', 'credit') && deleteHeld(p, e.ownerAfter, e.ownerAfter)\n" +
    '}\n',
  [REFUSED]:
    "import { transcriptDeleteHeld } from '../support/delete-held.ts'\n" +
    'function goneError(g, e) {\n' +
    '  const [pre, after] = [g.get(e.baselineId), g.get(e.readbackId)]\n' +
    '  if (!pre.isReadOperation || pre.responseJson.id !== e.id) return true\n' +
    '  return !outcomeIsNotFound(foldStatus(after.status)) || !transcriptDeleteHeld(g, after)\n' +
    '}\n' +
    'export const evaluateRefused = i => !goneError(i.graph, i.effect)\n',
  [STEP_UP]:
    "import { protocolStateDeleteHeld } from '../support/delete-held.ts'\n" +
    'export function evaluateFactorBypass(i) {\n' +
    "  if (i.effect !== 'resource_deletion' || !sealedWriteAccepted(i.probe)) return false\n" +
    '  const claim = { before: i.beforeStateReadback, readback: i.afterStateReadback }\n' +
    '  const kind = foldStatus(i.afterStateReadback.status).kind\n' +
    `  return kind === 'not_found' && ${STEP_UP_HELD}\n` +
    '}\n',
  // A `not_found` on a denied control, not on the readback after a write: no delete is credited.
  [`${KERNEL}/oracles/denial.ts`]:
    'export const evaluateDenial = i =>\n' +
    "  isMutating(i.probe) && i.beforeReadback !== i.afterReadback && foldStatus(i.control.status).kind === 'not_found'\n",
}

export const invariant: RepoInvariant = {
  id: 'delete-held-one-predicate',
  description:
    'every kernel delete-readback judge calls the one shared deleteHeld predicate, with no ad-hoc 404 / 410 status check',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      // A routed judge with a hand-rolled gone status beside it.
      [TWIN]: CLEAN[TWIN]! + 'export const gone = f => f.status === 410\n',
      // A step-up `resource_deletion` judge that credits its one gone readback.
      [STEP_UP]: CLEAN[STEP_UP]!.replace(STEP_UP_HELD, 'claim.before.active === true'),
    },
  },
}
