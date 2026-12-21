/**
 * DJ-DB-OWNERSHIP-PLANE G3a: a prior round's re-send of a judged exchange, the claim re-run and never a grant (`layer:
 * kernel`; pure, sync, zero-I/O, zero-LLM, zero route / table / column vocabulary), extracted from the run veto
 * (`db-row-diff-run-vetoes.ts`) and shared with the sealer's premise scan (`actorReadsRow`):
 *  - `sameProbeReplay`: a byte-exact replay, or the same request shape whose bodies differ ONLY by one rotated host
 *    draw (`canarySwap`; QA c60-eb92297c3c: a draw on both wires, never the row's key, a map key or an issued id, and
 *    under `bracket_reads` custody held in a `text` cell of the bracket's host reads);
 *  - `priorCreateKeys` / `keyRotatedProbe`: the probe re-run on a prior round's freshly created key (the prior
 *    exempted owner create's own row). DBOP M5: a read re-run rotates the same way as a write (round 1's read of its
 *    own fresh row is the claim, re-run).
 */
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import type { CustodyArm } from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import {
  byteReplay,
  foldedId,
  norm,
  replayRequests,
  wholeWire,
  type PartySource,
} from './db-row-diff-parties.ts'
import { keyPlaneNames, probeRequestValues } from './db-row-diff-request-values.ts'
import { canaryTokensOf, carriesToken } from './db-row-ownership.ts'

/** The bracket as a re-send judge reads it: the sealed run, the probe, the judged row and its first and last reads. */
export interface ReplayFrame extends PartySource {
  readonly probe: CustodyArm
  readonly targetTable: string
  readonly targetPk: string
  readonly last: HostDbRowSnapshotFact
}

/** `pair[0]` is `pair[1]` with every `from` renamed `to` and nothing else: a bijective rename (neither side holds the other's). */
function renamedOnly(pair: readonly [string, string], from: string, to: string): boolean {
  const [a, b] = pair
  return from !== to && !a.includes(to) && !b.includes(from) && a.replaceAll(from, to) === b
}

/**
 * Where a rotated draw's custody is judged (`canarySwap`). Both kinds name the judged row's key (never a draw).
 * `bracket_reads`: the stage's run veto and the owner create hold the bracket's host-signed reads (its first and last),
 * and the re-sent exchange's draw must sit in one of their `text` cells. `premise_scan`: the sealer's grant-premise
 * scan (`actorReadsRow`) holds no host read; it runs only on a confirmed stage, whose run veto already judged every
 * prior write under `bracket_reads`, and keeps the wire seal alone.
 */
export type DrawCustody =
  | {
      readonly kind: 'bracket_reads'
      readonly targetPk: string
      readonly reads: readonly HostDbRowSnapshotFact[]
    }
  | { readonly kind: 'premise_scan'; readonly targetPk: string }

/** The bracket custody of `frame`: its row key and its first and last host reads. */
export const bracketCustody = (frame: ReplayFrame): DrawCustody => ({
  kind: 'bracket_reads',
  targetPk: frame.targetPk,
  reads: [frame.first, frame.last],
})

/**
 * Every >= 127-bit draw (`canaryTokensOf`) a `text` cell of the host reads holds (rows and grant frontier) that sits
 * inside no row's key: an id column (`uuid`, an integer) or a key is never a draw. Any incomplete read holds none.
 */
function heldDraws(reads: readonly HostDbRowSnapshotFact[]): ReadonlySet<string> {
  const rows: DbRowObservation[] = []
  for (const s of reads) {
    if (s.capture.kind !== 'complete') return new Set()
    rows.push(...s.capture.rows, ...(s.capture.links ?? []))
  }
  const keys = rows.map(r => foldedId(r.pk))
  return new Set(
    rows.flatMap(r =>
      r.cells.flatMap(c =>
        c.valueClass === 'text' && c.value.kind === 'text'
          ? canaryTokensOf(c.value.spelling).filter(t => !keys.some(k => k.includes(t)))
          : [],
      ),
    ),
  )
}

/**
 * QA c60-eb92297c3c: `t`, swapped on `arm`'s request, is a draw and never an address: it names no part of the judged
 * row's key either way, sits inside no map key of `arm`'s request (a JSON member name, a form key: a body-keyed record
 * id), and was served by no exchange of the run not sealed strictly after `arm` (an id the application issued, then
 * re-sent, is no draw; a non-whole wire may have served it: fail closed).
 */
function wireDraw(
  frame: Pick<ReplayFrame, 'p' | 'run'>,
  arm: CustodyArm,
  t: string,
  targetPk: string,
): boolean {
  if (carriesToken(t, targetPk) || carriesToken(targetPk, t)) return false
  const values = probeRequestValues(arm)
  if (values === null || keyPlaneNames(values).some(k => foldedId(k).includes(t))) return false
  return frame.run.every(y => {
    if (y.fact.exchangeId === arm.fact.exchangeId) return true
    const w = wholeWire(y)
    if (w !== null && !w.response.some(v => foldedId(v.value).includes(t))) return true
    return frame.p.view.order(arm.ref, y.ref) === 'before'
  })
}

/**
 * `x`'s body `a` is `ref`'s body `b` with exactly ONE >= 127-bit lowercase-hex draw (`canaryTokensOf`: maximal runs,
 * `uniformCanaryBits`) swapped for ONE other: `a` alone holds `tX`, `b` alone holds `tRef`, and renaming `tX` to `tRef`
 * makes them byte-equal. QA c60-eb92297c3c: both are draws on their own wire (`wireDraw`: never the row's key, a map
 * key, or an issued id), and under `bracket_reads` custody `tRef` is held in a `text` cell of the bracket's host reads
 * (`heldDraws`): two record keys, or two un-attested ids in a field, never rotate.
 */
function canarySwap(
  frame: Pick<ReplayFrame, 'p' | 'run'>,
  [x, ref]: readonly [CustodyArm, CustodyArm],
  [a, b]: readonly [string, string],
  custody: DrawCustody,
): boolean {
  const [ta, tb] = [new Set(canaryTokensOf(a)), new Set(canaryTokensOf(b))]
  const onlyA = [...ta].filter(t => !tb.has(t))
  const onlyB = [...tb].filter(t => !ta.has(t))
  if (onlyA.length !== 1 || onlyB.length !== 1) return false
  const [tX, tRef] = [onlyA[0]!, onlyB[0]!]
  if (!renamedOnly([a, b], tX, tRef)) return false
  if (!wireDraw(frame, x, tX, custody.targetPk) || !wireDraw(frame, ref, tRef, custody.targetPk))
    return false
  switch (custody.kind) {
    case 'bracket_reads':
      return heldDraws(custody.reads).has(tRef)
    case 'premise_scan':
      return true
    default: {
      const unreachable: never = custody
      throw new TypeError(`unknown draw custody ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * DJ-DB-OWNERSHIP-PLANE G3a: prior-round exchange `x` re-sends `ref` (the judged claim re-run, never a grant): a
 * byte-exact replay (`byteReplay`), or the same request shape (`replayRequests`: sender, operation, method, shaping
 * headers, cookie names, no session minted, a redirect only where `ref` redirected) on the exact path-and-query, both
 * sides whole, whose request bodies differ ONLY by swapping one host draw for another (`canarySwap` under `custody`).
 * Any other byte that differs (a role, a share field, a second draw, a record key) is no re-run.
 */
export function sameProbeReplay(
  frame: Pick<ReplayFrame, 'p' | 'run'>,
  x: CustodyArm,
  ref: CustodyArm,
  custody: DrawCustody,
): boolean {
  const { p } = frame
  if (byteReplay(p, x, ref)) return true
  const r = replayRequests(p, x, ref, 'as_of')
  if (r === null || r.path[0] !== r.path[1]) return false
  if (wholeWire(x) === null || wholeWire(ref) === null) return false
  return canarySwap(frame, [x, ref], r.body, custody)
}

/** Every >= 127-bit lowercase-hex draw (`canaryTokensOf`) owner write `x` sent in its path, query or body. */
function sentCanaries(x: CustodyArm): ReadonlySet<string> {
  const w = wholeWire(x)
  const content = (w?.request ?? []).filter(
    v => v.plane !== 'request_header' && v.plane !== 'cookie',
  )
  return new Set(content.flatMap(v => canaryTokensOf(v.value)))
}

/**
 * The fresh keys a prior round's exempted owner create (`prior`) was answered with (G3a): every high-entropy response
 * leaf other than the judged row's key that the bracket's first read never shows in the judged row or on its grant
 * frontier (an incomplete or frontier-less read shows none: fail closed). G3b: the frontier walk also pulls in that
 * prior create's OWN row (it points at the judged row's ancestors): a frontier row is set aside for key `k` only when
 * it IS the row `k`'s create made, i.e. ALL of: a row of the judged table keyed `k` (`foldedId`), present, owned by the
 * judged row's own `owned` principal and tenant, and holding in a cell a >= 127-bit draw (`canaryTokensOf`) a prior
 * create answered with `k` sent and the round's create `c0` never sent (its one rotated draw). Any other mention of `k`
 * (the judged row, an ancestor or join / share row, a sibling, an absent or foreign-owned row, a canary-less row) still
 * disqualifies `k`.
 */
export function priorCreateKeys(
  frame: ReplayFrame,
  c0: CustodyArm | null,
  prior: readonly CustodyArm[],
): readonly string[] {
  const capture = frame.first.capture
  if (c0 === null || capture.kind !== 'complete' || capture.links === undefined) return []
  const target = capture.rows.find(r => r.table === frame.targetTable && r.pk === frame.targetPk)
  if (target === undefined) return []
  const shown = [target, ...capture.links]
  const round = sentCanaries(c0)
  const answered = prior.map(x => ({
    keys: (wholeWire(x)?.response ?? []).map(v => v.value),
    draws: [...sentCanaries(x)].filter(c => !round.has(c)),
  }))
  const owner = target.owner
  const selfRow = (r: DbRowObservation, k: string): boolean => {
    if (owner.kind !== 'owned' || r.owner.kind !== 'owned') return false
    if (r.table !== frame.targetTable || foldedId(r.pk) !== foldedId(k)) return false
    if (r.presence !== 'present') return false
    if (norm(r.owner.principal) !== norm(owner.principal)) return false
    if (norm(r.owner.tenant) !== norm(owner.tenant)) return false
    const draws = answered.filter(a => a.keys.includes(k)).flatMap(a => a.draws)
    return r.cells.some(
      c => c.value.kind === 'text' && canaryTokensOf(c.value.spelling).some(t => draws.includes(t)),
    )
  }
  return [...new Set(answered.flatMap(a => a.keys))].filter(
    k =>
      isValidBaselineObjectId(k) &&
      foldedId(k) !== foldedId(frame.targetPk) &&
      !shown.some(
        r =>
          !selfRow(r, k) &&
          (carriesToken(r.pk, k) ||
            r.cells.some(c => c.value.kind === 'text' && carriesToken(c.value.spelling, k))),
      ),
  )
}

/**
 * G3a: prior-round actor exchange `x` (a write, or DBOP M5 a read) is the probe re-run on a prior round's fresh row: the same request shape
 * (`replayRequests`) whose path-and-query and body differ from the probe's ONLY by naming one of `keys` (a prior
 * exempted create's fresh key, `priorCreateKeys`) where the probe names the judged row's high-entropy key, `x` never
 * naming that key and the probe never naming the prior one. Returns the prior key (`null`: no such re-run).
 */
export function keyRotatedProbe(
  frame: ReplayFrame,
  x: CustodyArm,
  keys: readonly string[],
): string | null {
  const { p, probe, targetPk } = frame
  if (keys.length === 0 || !isValidBaselineObjectId(targetPk)) return null
  const r = replayRequests(p, x, probe, 'as_of')
  const [wx, wp] = [wholeWire(x), wholeWire(probe)]
  if (r === null || wx === null || wp === null) return null
  if (wx.request.some(v => carriesToken(v.value, targetPk))) return null
  const key = keys.find(
    k =>
      (r.path[0].includes(k) || r.body[0].includes(k)) &&
      !wp.request.some(v => carriesToken(v.value, k)) &&
      renamedOnly(r.path, k, targetPk) &&
      renamedOnly(r.body, k, targetPk),
  )
  return key ?? null
}
