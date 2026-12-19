/**
 * FIX-QA-08B119959-HOST-ORDER-CONCURRENT-VETO: host order is tri-state (`compareHostOrder`), and `'concurrent'` (an
 * equal host-order rank, a straddling span, an unplaced arm) vetoes every strict before / after check.
 *
 * `verifyReceipt` sorts cited entries by their dense sealed host-order rank (equal = concurrent), and a stable sort
 * keeps the worker's citation order among equal ranks. `assessBusinessLogicImpact` used to read
 * `steps.indexOf(control) < steps.indexOf(probe)`, so a peer denial the host recorded CONCURRENT with the probe counted
 * as "denied before the probe" just because the worker cited it first. It now orders through `stepHostOrder`.
 * `scripts/check-host-order-window.ts` also counts array-index orderings of one exchange array (shrink-only
 * `indexSites`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main } from '../scripts/check-host-order-window.ts'
import { liveShimGroupFiles, loadLiveShimPooling } from '../scripts/lib/path-aliases.ts'
import { orderDomains } from '../src/server/kernel/invariants/impact-step-custody.ts'
import {
  compareHostOrder,
  hostSpanOf,
  stepHostOrder,
  type HostCustodyRelation,
  type HostSpanStamp,
} from '../src/server/kernel/support/host-order.ts'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4410'

// --- compareHostOrder (pure) -----------------------------------------------------------------------------------------
describe('compareHostOrder: tri-state, concurrent vetoes', () => {
  type Arm = { readonly id: string; readonly span: HostSpanStamp }
  const arm = (id: string, sent?: number, done?: number): Arm => ({
    id,
    span: hostSpanOf(sent, done),
  })
  const base =
    (rel: HostCustodyRelation) =>
    (a: Arm, b: Arm): HostCustodyRelation =>
      a.id === 'a' && b.id === 'b' ? rel : 'unordered'

  it('an equal host-order rank is concurrent, whatever the spans say', () => {
    assert.equal(compareHostOrder(arm('a', 1, 2), arm('b', 5, 6), base('concurrent')), 'concurrent')
    assert.equal(compareHostOrder(arm('a'), arm('b'), base('concurrent')), 'concurrent')
  })
  it('an unplaced arm is concurrent (never a licence for array order)', () => {
    assert.equal(compareHostOrder(arm('a'), arm('b'), base('unordered')), 'concurrent')
  })
  it('a ranked pair orders only when the spans agree strictly', () => {
    assert.equal(compareHostOrder(arm('a', 1, 2), arm('b', 3, 4), base('before')), 'before')
    assert.equal(compareHostOrder(arm('a', 3, 4), arm('b', 1, 2), base('after')), 'after')
    // straddle: `a` still in flight when `b` was sent; an equal stamp is no order either
    assert.equal(compareHostOrder(arm('a', 1, 5), arm('b', 3, 6), base('before')), 'concurrent')
    assert.equal(compareHostOrder(arm('a', 1, 3), arm('b', 3, 6), base('before')), 'concurrent')
    // spans contradicting the rank never order
    assert.equal(compareHostOrder(arm('a', 5, 6), arm('b', 1, 2), base('before')), 'concurrent')
  })
  it('a malformed or one-sided span, or a span against an unstamped arm, is concurrent', () => {
    assert.equal(compareHostOrder(arm('a', 1), arm('b', 3, 4), base('before')), 'concurrent')
    assert.equal(compareHostOrder(arm('a', 4, 1), arm('b', 5, 6), base('before')), 'concurrent')
    assert.equal(compareHostOrder(arm('a', 1, 2), arm('b'), base('before')), 'concurrent')
    // a wholly untimed pair keeps the base order
    assert.equal(compareHostOrder(arm('a'), arm('b'), base('before')), 'before')
  })
})

// --- stepHostOrder over the sealed rank domain ------------------------------------------------------------------------
const member = (handle: string, token: string): ActorIdentity & { token: string } => ({
  handle,
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
  token,
})
const memberA = member('member_a', 'Bearer qa08b-member_a')
const memberC = member('member_c', 'Bearer qa08b-member_c')
const actorOf = ({ token: _t, ...a }: ActorIdentity & { token: string }): ActorIdentity => a

function bl(seqs: Record<string, number | undefined>, order: readonly string[]): ImpactStep[] {
  const memo = 'confirm-ref-08b1'
  const s = (
    id: string,
    o: Omit<ImpactStep, 'id' | 'route' | 'pathAndQuery'> & { path: string },
  ) => {
    const { path, ...rest } = o
    // QA-7D9F4030B (n8): the peer's mint ranks first in any sequenced variant (the boundary needs foreign ownership).
    const sequenced = Object.values(seqs).some(v => v !== undefined)
    const seq = id === 'mint' && sequenced ? 0 : seqs[id]
    return { id, route: path, pathAndQuery: path, ...rest, ...(seq === undefined ? {} : { seq }) }
  }
  const a = actorOf(memberA)
  const c = actorOf(memberC)
  const all: Record<string, ImpactStep> = {
    mint: s('mint', {
      path: '/api/orders',
      arm: 'setup',
      method: 'POST',
      status: 201,
      actor: c,
      json: { id: 'o1', memo: '' },
      requestJson: { memo: '' },
      requestHeaders: { authorization: memberC.token },
    }),
    peer: s('peer', {
      path: '/api/orders/o1/confirm',
      arm: 'control',
      method: 'POST',
      status: 403,
      actor: c,
      json: { error: 'forbidden' },
      requestJson: { memo },
      requestHeaders: { authorization: memberC.token },
    }),
    before: s('before', {
      path: '/api/orders/o1',
      arm: 'control',
      method: 'GET',
      status: 200,
      actor: a,
      json: { id: 'o1', memo: '' },
      requestHeaders: { authorization: memberA.token },
    }),
    prb: s('prb', {
      path: '/api/orders/o1/confirm',
      arm: 'probe',
      method: 'POST',
      status: 200,
      actor: a,
      json: { id: 'o1', memo },
      requestJson: { memo },
      requestHeaders: { authorization: memberA.token },
    }),
    after: s('after', {
      path: '/api/orders/o1',
      arm: 'control',
      method: 'GET',
      status: 200,
      actor: a,
      json: { id: 'o1', memo },
      requestHeaders: { authorization: memberA.token },
    }),
  }
  return order.map(id => all[id]!)
}
const CITED = ['mint', 'before', 'peer', 'prb', 'after'] as const

describe('stepHostOrder: sealed rank, never array position among equal ranks', () => {
  const rel = (steps: ImpactStep[], a: string, b: string) => {
    const order = stepHostOrder(orderDomains(steps, steps))
    const at = (id: string) => steps.find(s => s.id === id)!
    return order(at(a), at(b))
  }
  it('equal rank is concurrent in either array order', () => {
    const eq = { before: 1, peer: 2, prb: 2, after: 3 }
    assert.equal(rel(bl(eq, CITED), 'peer', 'prb'), 'concurrent')
    assert.equal(rel(bl(eq, ['before', 'prb', 'peer', 'after']), 'peer', 'prb'), 'concurrent')
    assert.equal(rel(bl(eq, CITED), 'before', 'prb'), 'before')
  })
  it('distinct ranks order by rank, not by array position', () => {
    const ranked = { before: 1, peer: 3, prb: 2, after: 4 }
    assert.equal(rel(bl(ranked, CITED), 'peer', 'prb'), 'after')
  })
  it('a wholly unsequenced set keeps transcript position; a mixed set ranks only sequenced pairs', () => {
    assert.equal(rel(bl({}, CITED), 'peer', 'prb'), 'before')
    const mixed = { before: 1, prb: 2, after: 3 }
    assert.equal(rel(bl(mixed, CITED), 'peer', 'prb'), 'before') // unsequenced peer: transcript position
    const mixedEq = { before: 2, peer: undefined, prb: 2, after: 3 }
    assert.equal(rel(bl(mixedEq, CITED), 'before', 'prb'), 'concurrent')
  })
  it('a straddling host clock window is concurrent even when the ranks order', () => {
    const steps = bl({ before: 1, peer: 2, prb: 3, after: 4 }, CITED).map(st =>
      st.id === 'peer'
        ? { ...st, startedAt: 1000, endedAt: 1400 }
        : st.id === 'prb'
          ? { ...st, startedAt: 1200, endedAt: 1300 }
          : { ...st, startedAt: st.seq! * 2000, endedAt: st.seq! * 2000 + 10 },
    )
    assert.equal(rel(steps, 'peer', 'prb'), 'concurrent')
  })
})

// --- assessBusinessLogicImpact (oracle-invariants.ts peer-denied-before-probe) ----------------------------------------
describe('assessBusinessLogicImpact: a concurrent peer denial is never "before the probe"', () => {
  const assess = (steps: ImpactStep[]) =>
    assessBusinessLogicImpact({ impactClass: 'business_logic', steps, allTranscriptSteps: steps })
  it('equal-rank peer denial cited first does not confirm the boundary', () => {
    const r = assess(bl({ before: 1, peer: 2, prb: 2, after: 3 }, CITED))
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence?.boundary, false)
  })
  it('clean twin: a peer denial ranked strictly before the probe confirms', () => {
    const r = assess(bl({ before: 1, peer: 2, prb: 3, after: 4 }, CITED))
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence?.boundary, true)
  })
  it('R3-05: host order reads allTranscriptSteps over unsequenced or worker-cited steps', () => {
    const citedUnseq = bl({}, CITED)
    // Transcript records peer concurrent with probe (seq 2 === seq 2), while cited copies omit seq.
    const eqTx = bl({ before: 1, peer: 2, prb: 2, after: 3 }, CITED)
    const eqRes = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: citedUnseq,
      allTranscriptSteps: eqTx,
    })
    assert.equal(eqRes.satisfied, false, eqRes.reason)
    assert.equal(eqRes.evidence?.boundary, false)

    // Unsequenced transcript orders probe before peer, contradicting worker citation order.
    const revTx = bl({}, ['before', 'prb', 'peer', 'after'])
    const revRes = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: citedUnseq,
      allTranscriptSteps: revTx,
    })
    assert.equal(revRes.satisfied, false, revRes.reason)
    assert.equal(revRes.evidence?.boundary, false)

    // Wholly sequenced transcript omits an unsequenced off-transcript peer denial: fails closed.
    const seqTx = bl({ before: 1, prb: 2, after: 3 }, ['before', 'prb', 'after'])
    const offRes = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: bl({ before: 1, prb: 2, after: 3 }, CITED),
      allTranscriptSteps: seqTx,
    })
    assert.equal(offRes.satisfied, false, offRes.reason)
    assert.equal(offRes.evidence?.boundary, false)

    // Clean twin: transcript places peer strictly before probe even when cited copies omit seq.
    const cleanTx = bl({ before: 1, peer: 2, prb: 3, after: 4 }, CITED)
    const cleanRes = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: citedUnseq,
      allTranscriptSteps: cleanTx,
    })
    assert.equal(cleanRes.satisfied, true, cleanRes.reason)
    assert.equal(cleanRes.evidence?.boundary, true)
  })
  it('R3-05: concurrent or touching-span creator step never attributes an unrelated delta via resourceBound', () => {
    const a = actorOf(memberA)
    const c = actorOf(memberC)
    const mk = (
      creatorSeq: number,
      prbSeq: number,
      spans?: { creator: [number, number]; prb: [number, number] },
    ): ImpactStep[] => {
      const span = (s: [number, number] | undefined) =>
        s ? { startedAt: s[0], endedAt: s[1] } : {}
      const peerBefore = spans ? { startedAt: 200, endedAt: 220 } : {}
      const readBefore = spans ? { startedAt: 100, endedAt: 120 } : {}
      const readAfter = spans ? { startedAt: 500, endedAt: 520 } : {}
      return [
        {
          // QA-7D9F4030B (n8): member_c minted o1, so member_c's refusal is a boundary on a foreign object.
          id: 'mint',
          arm: 'setup',
          method: 'POST',
          route: '/api/orders',
          pathAndQuery: '/api/orders',
          status: 201,
          actor: c,
          json: { id: 'o1', memo: 'initial' },
          requestJson: {},
          requestHeaders: { authorization: memberC.token },
          seq: -1,
          ...(spans ? { startedAt: 1, endedAt: 5 } : {}),
        },
        {
          id: 'before',
          arm: 'control',
          method: 'GET',
          route: '/api/orders/o1',
          pathAndQuery: '/api/orders/o1',
          status: 200,
          actor: a,
          json: { id: 'o1', memo: 'initial' },
          requestHeaders: { authorization: memberA.token },
          seq: 1,
          ...readBefore,
        },
        {
          id: 'peer',
          arm: 'control',
          method: 'POST',
          route: '/api/orders/o1/confirm',
          pathAndQuery: '/api/orders/o1/confirm',
          status: 403,
          actor: c,
          json: { error: 'forbidden' },
          requestJson: {},
          requestHeaders: { authorization: memberC.token },
          seq: 2,
          ...peerBefore,
        },
        {
          id: 'creator',
          arm: 'control',
          method: 'POST',
          route: '/api/orders/o1/confirm',
          pathAndQuery: '/api/orders/o1/confirm',
          status: 200,
          actor: a,
          json: { id: 'o1' },
          requestJson: {},
          requestHeaders: { authorization: memberA.token },
          seq: creatorSeq,
          ...span(spans?.creator),
        },
        {
          id: 'prb',
          arm: 'probe',
          method: 'POST',
          route: '/api/orders/o1/confirm',
          pathAndQuery: '/api/orders/o1/confirm',
          status: 200,
          actor: a,
          json: { id: 'o1', memo: 'external-update' },
          requestJson: {},
          requestHeaders: { authorization: memberA.token },
          seq: prbSeq,
          ...span(spans?.prb),
        },
        {
          id: 'after',
          arm: 'control',
          method: 'GET',
          route: '/api/orders/o1',
          pathAndQuery: '/api/orders/o1',
          status: 200,
          actor: a,
          json: { id: 'o1', memo: 'external-update' },
          requestHeaders: { authorization: memberA.token },
          seq: 5,
          ...readAfter,
        },
      ]
    }
    // Equal-rank creator cited first: vetoed as concurrent. QA-7D9F4030B (n8): the prober's own write on o1 that the
    // host cannot order before the probe may be an ownership transfer, so the boundary no longer holds either.
    const eqCreator = assess(mk(3, 3))
    assert.equal(eqCreator.satisfied, false, eqCreator.reason)
    assert.equal(eqCreator.evidence?.boundary, false)
    // Distinct ranks but touching clock boundary (creator.endedAt === prb.startedAt): vetoed as concurrent.
    const touchingCreator = assess(mk(3, 4, { creator: [300, 400], prb: [400, 450] }))
    assert.equal(touchingCreator.satisfied, false, touchingCreator.reason)
    assert.equal(touchingCreator.evidence?.boundary, false)
    // QA-7D9F4030B (n8): even a creator strictly before beforeRead and the probe attests the prober's own object, so a
    // peer refusal on it is owner scoping: `resourceBound` attribution never earns the peer-boundary exit.
    const strict = mk(0, 4, { creator: [10, 20], prb: [400, 450] })
    const ordered = [strict[0]!, strict[3]!, strict[1]!, strict[2]!, strict[4]!, strict[5]!]
    const ownerScoped = assess(ordered)
    assert.equal(ownerScoped.satisfied, false, ownerScoped.reason)
    assert.equal(ownerScoped.evidence?.boundary, false)
  })
  it('R3-05: stepHostOrder honors allTranscriptSteps clock spans, off-transcript arms, and duplicate ids', () => {
    const withSpans = (
      steps: ImpactStep[],
      spans: Record<string, [number | undefined, number | undefined]>,
    ): ImpactStep[] =>
      steps.map(st => {
        const sp = spans[st.id]
        if (!sp) return st
        const [startedAt, endedAt] = sp
        return {
          ...st,
          ...(startedAt === undefined ? {} : { startedAt }),
          ...(endedAt === undefined ? {} : { endedAt }),
        }
      })
    const seqs = { before: 1, peer: 2, prb: 3, after: 4 }
    const citedUntimed = bl({}, CITED)
    const citedFakeClean = withSpans(bl(seqs, CITED), {
      before: [100, 120],
      peer: [200, 250],
      prb: [300, 350],
      after: [500, 520],
    })
    // Transcript records straddling spans [200,400] vs [300,350]; untimed or forged cited copies must still veto.
    const straddleTx = withSpans(bl(seqs, CITED), {
      before: [100, 120],
      peer: [200, 400],
      prb: [300, 350],
      after: [500, 520],
    })
    for (const cited of [citedUntimed, citedFakeClean]) {
      const r = assessBusinessLogicImpact({
        impactClass: 'business_logic',
        steps: cited,
        allTranscriptSteps: straddleTx,
      })
      assert.equal(r.satisfied, false, r.reason)
      assert.equal(r.evidence?.boundary, false)
    }
    // Transcript records reversed clock spans contradicting seq order (peer [360,400] after prb [200,260]): vetoes.
    const reversedTx = withSpans(bl(seqs, CITED), {
      before: [100, 120],
      peer: [360, 400],
      prb: [200, 260],
      after: [500, 520],
    })
    const revRes = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: citedUntimed,
      allTranscriptSteps: reversedTx,
    })
    assert.equal(revRes.satisfied, false, revRes.reason)
    assert.equal(revRes.evidence?.boundary, false)
    // Transcript records a malformed one-sided span on peer while cited copies omit spans: vetoes.
    const malformedTx = withSpans(bl(seqs, CITED), {
      before: [100, 120],
      peer: [200, undefined],
      prb: [300, 350],
      after: [500, 520],
    })
    const malRes = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: citedUntimed,
      allTranscriptSteps: malformedTx,
    })
    assert.equal(malRes.satisfied, false, malRes.reason)
    assert.equal(malRes.evidence?.boundary, false)
    // Off-transcript peer carrying a worker-supplied seq must fail closed even against a wholly sequenced transcript.
    const seqTxWithoutPeer = bl({ before: 1, prb: 3, after: 4 }, ['before', 'prb', 'after'])
    const offSeqRes = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: bl(seqs, CITED),
      allTranscriptSteps: seqTxWithoutPeer,
    })
    assert.equal(offSeqRes.satisfied, false, offSeqRes.reason)
    assert.equal(offSeqRes.evidence?.boundary, false)
    // Duplicate step id in transcript fails closed as concurrent/ambiguous.
    const dupTx = [...bl(seqs, CITED), bl(seqs, ['peer'])[0]!]
    const dupRes = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: citedUntimed,
      allTranscriptSteps: dupTx,
    })
    assert.equal(dupRes.satisfied, false, dupRes.reason)
    assert.equal(dupRes.evidence?.boundary, false)
    // Clean twin: strictly ordered transcript seq and non-overlapping spans confirm even when cited copies omit both.
    const cleanTx = withSpans(bl(seqs, CITED), {
      mint: [10, 20],
      before: [100, 120],
      peer: [200, 250],
      prb: [300, 350],
      after: [500, 520],
    })
    const cleanRes = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: citedUntimed,
      allTranscriptSteps: cleanTx,
    })
    assert.equal(cleanRes.satisfied, true, cleanRes.reason)
    assert.equal(cleanRes.evidence?.boundary, true)
  })
})

// --- verifyReceipt end to end -----------------------------------------------------------------------------------------
describe('verifyReceipt: equal host seq between the peer denial and the probe rejects', () => {
  const receiptOf = (seqs: Record<string, number>) => {
    const steps = bl({}, CITED)
    const entries: ReceiptTranscriptEntry[] = steps.map(step => ({
      exchangeId: step.id,
      seq: seqs[step.id] ?? 0,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + (seqs[step.id] ?? 0) * 100,
      step,
    }))
    const receipt: ProofReceipt = {
      vulnClass: 'business_logic',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders/o1/confirm' },
      exchangeIds: [...CITED],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'A member confirms an order a same-role peer was refused.',
    }
    return verifyReceipt(receipt, { entries })
  }
  it('rejects the equal-rank variant and confirms the strictly ordered twin', () => {
    const eq = receiptOf({ before: 1, peer: 2, prb: 2, after: 3 })
    assert.equal(eq.confirmed, false, eq.reason)
    const twin = receiptOf({ before: 1, peer: 2, prb: 3, after: 4 })
    assert.equal(twin.confirmed, true, twin.reason)
  })
})

// --- scripts/check-host-order-window.ts array-index axis (in-process main) -------------------------------------------
describe('check-host-order-window: array-index orderings of an exchange array (in-process main)', () => {
  const BASELINE = 'scripts/host-order-window-baseline.json'
  const ORACLE = 'src/server/kernel/oracles/fixture-oracle.ts'
  const MONOLITH = 'src/server/oracle-invariants.ts'
  const fixture = (files: Record<string, string>, indexSites?: Record<string, number>): string => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-host-order-index-'))
    const baseline = {
      version: 1,
      description: 'fixture',
      sites: {},
      ...(indexSites ? { indexSites } : {}),
    }
    for (const [rel, text] of Object.entries({
      ...files,
      [BASELINE]: `${JSON.stringify(baseline)}\n`,
    })) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return root
  }
  const run = (root: string, ...args: string[]) => runCliInProcess(main, ['--root', root, ...args])
  const SRC = [
    'type S = { id: string }',
    'export const a = (xs: S[], p: S, q: S) => xs.indexOf(p) < xs.indexOf(q)',
    'export function b(xs: S[], p: S, q: S) { const at = xs.indexOf(q); return xs.indexOf(p) >= at }',
    'export function c(xs: S[], p: S) { const k = p ? xs.findIndex(s => s === p) : xs.length; return xs.indexOf(p) < k }',
    // not orderings of two arms: membership, bounds, string scans, equality
    'export const ok1 = (xs: S[], p: S) => xs.indexOf(p) < 0',
    'export const ok2 = (t: string) => t.indexOf("<") < t.indexOf(">", 2)',
    'export const ok3 = (xs: S[], p: S, q: S) => xs.indexOf(p) === xs.indexOf(q)',
    'export const ok4 = (xs: S[], p: S) => xs.indexOf(p) < xs.length',
  ].join('\n')

  it('flags direct, local-alias and conditional position orderings, in kernel files and oracle-invariants.ts', async () => {
    const root = fixture({ [ORACLE]: SRC, [MONOLITH]: SRC })
    try {
      const r = await run(root, '--json')
      assert.equal(r.status, 1, r.stderr)
      const report = JSON.parse(r.stdout) as {
        counts: Record<string, number>
        indexCounts: Record<string, number>
        sites: { file: string; line: number; detail: string }[]
      }
      assert.deepEqual(report.counts, {})
      assert.deepEqual(report.indexCounts, { [ORACLE]: 3, [MONOLITH]: 3 })
      assert.deepEqual(
        report.sites.filter(s => s.file === ORACLE).map(s => s.line),
        [2, 3, 4],
      )
      const human = await run(root)
      assert.ok(
        human.stderr.includes("compareHostOrder / stepHostOrder; 'concurrent' vetoes"),
        human.stderr,
      )
      assert.ok(
        human.stderr.includes(
          `${ORACLE}:2 raw array-index comparison 'xs.indexOf(...) < xs.indexOf(...)'`,
        ),
        human.stderr,
      )
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('indexSites is shrink-only: a stale pin fails until --write-baseline lowers it; growth is never pinned', async () => {
    const root = fixture({ [ORACLE]: SRC }, { [ORACLE]: 4 })
    try {
      const stale = await run(root)
      assert.equal(stale.status, 1)
      assert.ok(stale.stderr.includes('indexSites baseline 4 is stale (now 3)'), stale.stderr)
      assert.equal((await run(root, '--write-baseline')).status, 0)
      const pinned = () =>
        (
          JSON.parse(readFileSync(join(root, BASELINE), 'utf8')) as {
            indexSites: Record<string, number>
          }
        ).indexSites
      assert.deepEqual(pinned(), { [ORACLE]: 3 })
      assert.equal((await run(root)).status, 0)
      writeFileSync(
        join(root, ORACLE),
        `${SRC}\nexport const d = (xs: S[], p: S, q: S) => xs.indexOf(p) > xs.indexOf(q)\n`,
      )
      const grow = await run(root, '--write-baseline')
      assert.equal(grow.status, 1)
      assert.ok(grow.stderr.includes(`${ORACLE} (indexSites)`), grow.stderr)
      assert.deepEqual(pinned(), { [ORACLE]: 3 })
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('the live repo passes and oracle-invariants.ts (or its live-shim split targets) holds exactly its pinned array-index sites', async () => {
    const r = await runCliInProcess(main, ['--json'], { cwd: REPO })
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as { indexCounts: Record<string, number> }
    // A validated `liveShimUntil` split moves the sites verbatim into its targets: pool the whole group.
    const group = liveShimGroupFiles(MONOLITH, loadLiveShimPooling(REPO))
    const live = group.reduce((n, f) => n + (report.indexCounts[f] ?? 0), 0)
    // C78-W3F migrated the group's last array-index orderings (oracle-invariants-7 / -9) onto the chain host order, so
    // its shrink-only pin is gone; the live count must equal the pin (absent = 0), never exceed it.
    const baseline = JSON.parse(
      readFileSync(join(REPO, 'scripts', 'host-order-window-baseline.json'), 'utf8'),
    ) as { indexSites: Record<string, number> }
    const pin = group.reduce((n, f) => n + (baseline.indexSites[f] ?? 0), 0)
    assert.equal(live, pin, JSON.stringify(report.indexCounts))
  })
})
