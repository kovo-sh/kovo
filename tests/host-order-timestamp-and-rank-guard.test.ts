/**
 * QA-3E3142DEB: `scripts/check-host-order-window.ts` also rejects raw host-clock (`timestampMs` / `timestamp`) and
 * completion-rank (`completionRank` / `doneRank` / `rank`) ordering comparisons, not only `seq` / `factLogSeq`.
 *
 * A single `timestampMs` is one instant (send or done, never the span) and a completion rank is completion order, so
 * either misses a straddle (`a.sent < b.sent < a.done`). Every case runs the guard's `main` in process
 * (`runCliInProcess`; spawn parity lives in `run-cli-in-process-parity.test.ts`) against a fixture root.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  citedHostOrder,
  readsCreatedObject,
} from '../src/server/kernel/invariants/impact-step-binding.ts'
// The facade loads the oracle-invariants-* import cycle in its initialization order (a direct -3 import first hits a TDZ).
import '../src/server/oracle-invariants.ts'
import { main } from '../scripts/check-host-order-window.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { resourceIdsInJson } from '../src/server/kernel/invariants/oracle-invariants-3.ts'
import { findPersistence } from '../src/server/kernel/invariants/oracle-invariants-4.ts'
import {
  assessBoundary,
  assessImpactEvidence,
  assessMfaBypass,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BASELINE = 'scripts/host-order-window-baseline.json'
const ORACLE = 'src/server/kernel/oracles/fixture-oracle.ts'
/** Non-kernel SCAN_FILES entry (now a re-export shim); fixtures still exercise its scan path. */
const RECEIPT = 'src/server/composite-receipt.ts'
// C63-W1E split the composite-receipt kernel into src/server/kernel/receipts/composite-receipt-<n>.ts modules.
const RECEIPT_SPLIT = /^src\/server\/kernel\/receipts\/composite-receipt-\d+\.ts$/
/**
 * Raw host-clock sites pinned on the pre-split src/server/composite-receipt.ts (moved verbatim, same count): 8
 * timestampMs reads plus the receivedAtMs read c79 Move #7 widened the scanner to count, less the composite-receipt-3
 * async_job readback site FIX-QA-03AAD72E4-ORDER-PINS-BATCH1 migrated onto host-order.ts and the composite-receipt-5
 * Mode-B pre-chain control site QA-4C9322568-FLUSH3-MODE-B-PRECHAIN-STRADDLE migrated onto c.idx.after.
 */
const RECEIPT_TIMESTAMP_SITES = 7

interface Report {
  readonly ok: boolean
  readonly counts: Record<string, number>
  readonly sites: { readonly file: string; readonly line: number; readonly detail: string }[]
}

async function withFixture(
  files: Record<string, string>,
  sites: Record<string, number>,
  body: (root: string) => Promise<void>,
): Promise<void> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-host-order-ts-rank-'))
  const pins = Object.fromEntries(Object.entries(sites).sort(([a], [b]) => (a < b ? -1 : 1)))
  const all = {
    ...files,
    [BASELINE]: `${JSON.stringify({ version: 1, description: 'fixture', sites: pins }, null, 2)}\n`,
  }
  try {
    for (const [rel, text] of Object.entries(all)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    await body(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const run = (args: readonly string[]) => runCliInProcess(main, args)

async function scan(root: string): Promise<{ status: number; report: Report }> {
  const r = await run(['--root', root, '--json'])
  return { status: r.status, report: JSON.parse(r.stdout) as Report }
}

describe('check-host-order-window: raw timestamp comparisons (in-process main)', () => {
  it('rejects direct, element, local-alias and helper timestampMs / timestamp orderings', async () => {
    const src = [
      'type E = { timestampMs?: number; timestamp?: number }',
      'const tsOf = (e: E): number => e.timestampMs ?? 0',
      'export const a = (p: E, q: E) => p.timestampMs! <= q.timestampMs!',
      'export const b = (p: E, q: E) => p["timestamp"]! > q["timestamp"]!',
      'export function c(p: E, q: E) { const t = p.timestampMs!; return t < 5 }',
      'export const d = (p: E, q: E) => tsOf(p) >= tsOf(q)',
      'export const ok = (p: E, q: E) => p.timestampMs === q.timestampMs',
    ].join('\n')
    await withFixture(
      {
        [ORACLE]: src,
        [RECEIPT]: 'export const r = (x: { timestampMs: number }) => x.timestampMs > 0\n',
      },
      {},
      async root => {
        const { status, report } = await scan(root)
        assert.equal(status, 1)
        assert.equal(report.ok, false)
        assert.deepEqual(report.counts, { [ORACLE]: 4, [RECEIPT]: 1 })
        assert.deepEqual(
          report.sites.filter(s => s.file === ORACLE).map(s => [s.line, s.detail]),
          [
            [3, "raw timestamp comparison '.timestampMs <='"],
            [4, "raw timestamp comparison '['timestamp'] >'"],
            [5, "raw timestamp comparison 't <'"],
            [6, "raw timestamp comparison 'tsOf(...) >='"],
          ],
        )
        const human = await run(['--root', root])
        assert.equal(human.status, 1)
        assert.ok(human.stderr.includes(`${ORACLE}:3 raw timestamp comparison`), human.stderr)
      },
    )
  })

  it('a pinned legacy timestamp site passes; one more fails', async () => {
    const one = 'export const a = (p: { timestampMs: number }) => p.timestampMs < 1\n'
    await withFixture({ [ORACLE]: one }, { [ORACLE]: 1 }, async root => {
      assert.equal((await run(['--root', root])).status, 0)
      writeFileSync(
        join(root, ORACLE),
        `${one}export const b = (p: { timestampMs: number }) => p.timestampMs > 9\n`,
      )
      const r = await run(['--root', root])
      assert.equal(r.status, 1)
      assert.ok(r.stderr.includes('> baseline 1'), r.stderr)
    })
  })
})

describe('check-host-order-window: raw completion-rank comparisons (in-process main)', () => {
  it('rejects completionRank / doneRank / .rank reads and rank-helper locals', async () => {
    const src = [
      'type R = { completionRank: number; doneRank: number }',
      'type T = { rank: ReadonlyMap<string, number> }',
      'export const a = (p: R, q: R) => p.completionRank < q.completionRank',
      'export const b = (p: R, q: R) => p.doneRank >= q.doneRank',
      'export function c(tl: T, x: string, y: string) {',
      '  const at = (k: string): number => tl.rank.get(k)!',
      '  const s = at(x)',
      '  return s < at(y)',
      '}',
    ].join('\n')
    await withFixture({ [ORACLE]: src }, {}, async root => {
      const { status, report } = await scan(root)
      assert.equal(status, 1)
      assert.deepEqual(
        report.sites.map(s => [s.line, s.detail]),
        [
          [3, "raw completion-rank comparison '.completionRank <'"],
          [4, "raw completion-rank comparison '.doneRank >='"],
          [8, "raw completion-rank comparison 's <'"],
        ],
      )
    })
  })

  it('does not flag a shadowing loop index, a bare non-order `rank`, or the canonical comparator', async () => {
    const src = [
      'declare const roleRank: (r: string) => number',
      'export function f(tl: { rank: Map<string, number> }, k: string) {',
      '  const i = tl.rank.get(k)!',
      '  return i === 0',
      '}',
      'export function g(xs: number[]) { for (let i = 0; i < xs.length; i++) void xs[i] }',
      'export function h(role: string) { const rank = roleRank(role); return rank < 0 }',
      'export function k(timestamp: number) { return timestamp > 0 }',
    ].join('\n')
    await withFixture(
      {
        [ORACLE]: src,
        'src/server/kernel/support/host-order.ts':
          'export const z = (p: { timestampMs: number; completionRank: number }) => p.timestampMs < p.completionRank\n',
      },
      {},
      async root => {
        const { status, report } = await scan(root)
        assert.equal(status, 0, JSON.stringify(report.sites))
        assert.deepEqual(report.counts, {})
      },
    )
  })
})

describe('check-host-order-window: live repo pins the legacy timestamp / rank sites', () => {
  it('passes and counts the queued composite-receipt timestamp sites (flow-canary retired)', async () => {
    const r = await runCliInProcess(main, ['--json'], { cwd: REPO })
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as Report
    const has = (file: string, kind: string) =>
      report.sites.some(s => s.file === file && s.detail.startsWith(`raw ${kind} comparison`))
    const receiptTs = report.sites.filter(
      s => RECEIPT_SPLIT.test(s.file) && s.detail.startsWith('raw timestamp comparison'),
    )
    assert.equal(
      receiptTs.length,
      RECEIPT_TIMESTAMP_SITES,
      'composite-receipt dagMintedCaps raw timestampMs sites are pinned',
    )
    assert.ok(
      !has('src/server/kernel/oracles/flow-canary.ts', 'completion-rank'),
      'flow-canary rank window migrated onto the obligation IR (no legacy site)',
    )
  })
})

/**
 * C78-W3E-OBLIGATION-IR-INVARIANTS-2 (+ R3-05 review): a step the chain cites after a create, but whose host clock span
 * straddles it (sent before the create was sent), may have served the minted id before the create existed, so the id
 * is not fresh. The verdict rejects it through the host-ordered freshness veto (`unseenBeforeProbe`).
 * `readsCreatedObject` / `freshRecordId` stay citation splits: both feed nominations and the `rec.fresh` veto, so a
 * host-order narrowing there would move a pick or drop the veto (review counterexample below). Twin: the same step sent
 * after the create completed.
 */
describe('C78-W3E chain order: host spans, not citation position, split pre / post probe', () => {
  const actor: ActorIdentity = {
    handle: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    auth: 'bearer',
    sameSite: null,
  }
  const NEW = 'ord_7Qk2Lm9Px4'
  const step = (
    id: string,
    method: string,
    path: string,
    json: unknown,
    span?: readonly [number, number],
  ): ImpactStep => ({
    id,
    arm: id === 'prb' ? 'probe' : 'control',
    method,
    status: method === 'POST' ? 201 : 200,
    actor,
    route: path,
    pathAndQuery: path,
    json,
    body: JSON.stringify(json),
    ...(span ? { startedAt: span[0], endedAt: span[1] } : {}),
  })
  const chain = (seenSpan?: readonly [number, number], timed = true) => {
    const at = (s: readonly [number, number]) => (timed ? s : undefined)
    const before = step('before', 'GET', '/v1/settings', { theme: 'dark' }, at([100, 120]))
    const probe = step('prb', 'POST', '/v1/orders', { id: NEW, item: 'lamp' }, at([200, 300]))
    const seen = step('seen', 'GET', '/v1/activity', { ref: NEW }, seenSpan && at(seenSpan))
    const after = step(
      'after',
      'GET',
      `/v1/orders/${NEW}`,
      { id: NEW, item: 'lamp' },
      at([400, 420]),
    )
    return { steps: [before, probe, seen, after], probe, after }
  }
  const created = (c: ReturnType<typeof chain>) =>
    readsCreatedObject(c.steps, c.probe, c.after, resourceIdsInJson)
  const persisted = (c: { steps: ImpactStep[]; probe: ImpactStep }) =>
    findPersistence({ steps: c.steps, oracleEvents: [] } as never, c.probe).persisted

  it('rejects: a read cited after the create but in flight across it may have served the id first', () => {
    assert.equal(persisted(chain([150, 260])), false)
  })

  it('twin: the same read sent after the create completed leaves the id fresh', () => {
    assert.equal(created(chain([320, 340])), true)
    assert.equal(persisted(chain([320, 340])), true)
  })

  it('readsCreatedObject stays a citation nomination; untimed chains keep the citation split', () => {
    assert.equal(created(chain([150, 260])), true)
    assert.equal(created(chain([150, 260], false)), true)
  })

  // R3-05 counterexample: the readback addresses a second minted id while its row carries the create's root id, which
  // a straddling read already served. A host-order null from `freshRecordId` dropped `rec.fresh` and so the created-id
  // veto: base rejected this chain, the unreviewed head confirmed it.
  const rootChain = (seenSpan: readonly [number, number]) => {
    const [root, line] = ['ord_7Qk2Lm9Px4', 'ln_Rt5Vb8Nw3Z']
    const at = (s: ImpactStep, span: readonly [number, number], body = '') =>
      ({ ...s, requestBody: body, startedAt: span[0], endedAt: span[1] }) as ImpactStep
    const probe = at(
      step('prb', 'POST', '/v1/orders', { id: root, invoice_id: line, item: 'lamp' }),
      [200, 300],
      JSON.stringify({ item: 'lamp' }),
    )
    const steps = [
      at(step('before', 'GET', '/v1/settings', { theme: 'dark' }), [100, 120]),
      probe,
      at(step('seen', 'GET', '/v1/activity', { ref: root }), seenSpan),
      at(
        step('after', 'GET', `/v1/lines/${line}`, { items: [{ id: root, item: 'lamp' }] }),
        [400, 420],
      ),
    ]
    return { steps, probe }
  }

  it('rejects: a straddling read served the root id of a create read back through a second minted id', () => {
    assert.equal(persisted(rootChain([150, 260])), false)
  })

  it('twin: the root id first served after the create completed keeps the created-object TP', () => {
    assert.equal(persisted(rootChain([320, 340])), true)
  })

  it('citedHostOrder: a pair cited against host order is concurrent; citedBefore stays a citation nomination', () => {
    const [a, b] = [{ id: 'a' }, { id: 'b' }]
    const order = citedHostOrder([a, b], (x, y) => (x === b && y === a ? 'before' : 'after'))
    assert.equal(order(a, b), 'concurrent')
    assert.equal(order(b, a), 'concurrent')
    assert.equal(order.citedBefore(a, b), true)
    const agreed = citedHostOrder([a, b], (x, y) => (x === a && y === b ? 'before' : 'after'))
    assert.equal(agreed(a, b), 'before')
    assert.equal(agreed(b, a), 'after')
  })
})

// C78-W3F: oracle-invariants-7 / -9 split by `citedHostOrder` (citation nominates, host order judges the confirming
// pair). Each rejecting case confirmed on base (the position split ignored host spans); each twin confirms on both.
describe('C78-W3F chain order: MFA gate, boundary crossing and stored markup sender need host order', () => {
  const who = (handle: string): ActorIdentity => ({
    handle,
    role: 'member',
    tenant: 'tenant-a',
    auth: 'bearer',
    sameSite: null,
  })
  const [A, P] = [who('member_a'), who('member_p')]
  const at = (span: readonly [number, number] | undefined) =>
    span ? { startedAt: span[0], endedAt: span[1] } : {}
  const st = (
    id: string,
    arm: ImpactStep['arm'],
    method: string,
    path: string,
    actor: ActorIdentity,
    status: number,
    json: unknown,
    span?: readonly [number, number],
    requestJson?: unknown,
  ): ImpactStep => ({
    id,
    arm,
    method,
    route: path,
    pathAndQuery: path,
    status,
    actor,
    json,
    body: JSON.stringify(json),
    requestHeaders: { authorization: `Bearer tok-${actor.handle}` },
    ...(requestJson === undefined ? {} : { requestJson, requestBody: JSON.stringify(requestJson) }),
    ...at(span),
  })

  const mfa = (post: readonly [number, number] | undefined, timed = true) =>
    assessMfaBypass({
      impactClass: 'authorization',
      steps: [
        st(
          'enrolled',
          'control',
          'GET',
          '/api/profile',
          A,
          200,
          { mfa_enabled: true },
          timed ? [0, 20] : undefined,
        ),
        st(
          'pre',
          'probe',
          'GET',
          '/api/reports/1001',
          A,
          403,
          { error: 'mfa_required' },
          timed ? [100, 120] : undefined,
        ),
        st(
          'challenge',
          'probe',
          'POST',
          '/api/mfa/verify',
          A,
          200,
          { ok: true },
          timed ? [200, 260] : undefined,
          {
            code: '000000',
          },
        ),
        st(
          'post',
          'probe',
          'GET',
          '/api/reports/1001',
          A,
          200,
          { id: 1001, title: 'figures' },
          post,
        ),
      ],
    })

  it('rejects: a grant read sent while the code check was still in flight crossed no gate', () => {
    const r = mfa([230, 300])
    assert.equal(r.satisfied, false, r.reason)
    assert.match(r.reason, /host order/)
  })

  it('twin: the grant read sent after the code check completed confirms; the untimed chain keeps the position split', () => {
    assert.equal(mfa([300, 320]).satisfied, true)
    assert.equal(mfa(undefined, false).satisfied, true)
  })

  it('rejects: partially sequenced MFA chain where pre seq >= post seq across an unsequenced challenge', () => {
    const partial = (preSeq: number, postSeq: number) =>
      assessMfaBypass({
        impactClass: 'authorization',
        steps: [
          {
            ...st('enrolled', 'control', 'GET', '/api/profile', A, 200, { mfa_enabled: true }),
            seq: 1,
          },
          {
            ...st('pre', 'probe', 'GET', '/api/reports/1001', A, 403, { error: 'mfa_required' }),
            seq: preSeq,
          },
          st('challenge', 'probe', 'POST', '/api/mfa/verify', A, 200, { ok: true }, undefined, {
            code: '000000',
          }),
          {
            ...st('post', 'probe', 'GET', '/api/reports/1001', A, 200, {
              id: 1001,
              title: 'figures',
            }),
            seq: postSeq,
          },
        ],
      })
    // Reversed seq (pre after post) and tied seq (concurrent): neither crosses the gate despite unsequenced challenge.
    assert.equal(partial(10, 5).satisfied, false)
    assert.equal(partial(10, 10).satisfied, false)
    // Twin: pre strictly before post in host seq confirms.
    assert.equal(partial(5, 10).satisfied, true)
  })

  const boundary = (probe: readonly [number, number]) =>
    assessBoundary({
      impactClass: 'authorization',
      boundaryClass: 'access',
      steps: [
        st('ctl', 'control', 'GET', '/api/docs/1001', P, 403, { error: 'forbidden' }, [100, 200]),
        st('prb', 'probe', 'GET', '/api/docs/1001', A, 200, { id: 1001, title: 'theirs' }, probe),
      ],
    })

  it('rejects: a probe sent before the denied control completed does not cross that denial', () => {
    const r = boundary([150, 250])
    assert.equal(r.crossed, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  it('twin: the probe sent after the denied control completed crosses it', () => {
    const r = boundary([300, 320])
    assert.equal(r.arm, 'control_denied', r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  const NONCE = 'kovoW3fStoredNonce01'
  const HTML = { 'content-type': 'text/html; charset=utf-8' }
  const page = (
    id: string,
    arm: ImpactStep['arm'],
    body: string,
    span: readonly [number, number],
  ) =>
    ({
      ...st(id, arm, 'GET', '/notes/view', A, 200, undefined, span),
      json: undefined,
      body,
      responseHeaders: HTML,
    }) as ImpactStep
  const markup = (sender: readonly [number, number]) =>
    assessImpactEvidence({
      impactClass: 'markup',
      steps: [
        st('store', 'probe', 'POST', '/notes', A, 201, { id: 7 }, sender, {
          text: `<script>${NONCE}()</script>`,
        }),
        page('ctl', 'control', '<html><body><p>no notes</p></body></html>', [100, 120]),
        page('prb', 'probe', `<html><body><script>${NONCE}()</script></body></html>`, [300, 320]),
      ],
      probeNonces: [NONCE],
    })

  it('rejects: a stored write still in flight when the viewer page was sent did not plant its nonce', () => {
    assert.equal(markup([250, 350]).satisfied, false)
  })

  it('twin: the stored write completed before the viewer page was sent confirms', () => {
    const r = markup([0, 20])
    assert.equal(r.satisfied, true, r.reason)
  })
})
