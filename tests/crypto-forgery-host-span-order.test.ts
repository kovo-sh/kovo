/**
 * QA-14E6205D7: `crypto-forgery.ts` orders by host spans (`kernel/support/host-order.ts`), never by one raw
 * `timestampMs` instant, and `scripts/check-host-order-window.ts` scans every kernel-manifest file for raw timestamp
 * orderings.
 *
 * A single `timestampMs` is one instant of a span: a derivation stamped inside a straddling source or request span, a
 * readback overlapping the write it claims to witness, or a baseline overlapping that write all passed the raw check.
 * Each straddle fails closed; each clean strictly-between twin keeps confirming.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import type { CausalEdgeBinding, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  evaluateSignatureProvenanceGuard,
  hasBracketingBaselineDelta,
  isBoundReadbackDelta,
  sha256Hex,
  verifyDerivedCryptoBindingWitness,
  type DerivedCryptoSource,
} from '../src/server/kernel/invariants/crypto-forgery.ts'
import { main } from '../scripts/check-host-order-window.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { compactJws } from './helpers/compact-jws.ts'

const ORIGIN = 'https://api.example.test'
const JWS = compactJws({ sub: 'service' })
const DIGEST = sha256Hex(JWS)

type Clock = { readonly startedAt: number; readonly endedAt: number } | null

function entry(
  exchangeId: string,
  ts: number,
  clock: Clock,
  method: string,
  pathAndQuery: string,
  json: unknown,
  extra: Record<string, unknown> = {},
  actor = 'alice',
): HostTranscriptEntry {
  return {
    exchangeId,
    origin: ORIGIN,
    timestampMs: ts,
    actorPersona: actor,
    ...(clock ?? {}),
    ...extra,
    step: {
      id: exchangeId,
      arm: 'probe',
      method,
      pathAndQuery,
      status: 200,
      actor: { handle: actor, role: null, tenant: null, auth: 'bearer', sameSite: null },
      requestHeaders: { 'content-type': 'application/json', 'x-service-token': JWS },
      json,
    },
  } as unknown as HostTranscriptEntry
}
const byId = (...es: HostTranscriptEntry[]) => new Map(es.map(e => [e.exchangeId, e]))

describe('derived_crypto_binding orders the derivation instant between host spans', () => {
  const edge: Extract<CausalEdgeBinding, { kind: 'derived_crypto_binding' }> = {
    kind: 'derived_crypto_binding',
    fromHopId: 'h1',
    toHopId: 'h2',
    sourceCapabilityId: 'cap:h1:salt',
    alg: 'hs256',
  }
  const att = (ts: number) => ({
    derivedFromCapabilityId: 'cap:h1:salt',
    alg: 'HS256',
    artifactDigest: DIGEST,
    timestampMs: ts,
  })
  const request = (deriveTs: number, ts: number, clock: Clock) =>
    entry(
      'req',
      ts,
      clock,
      'POST',
      '/api/settle',
      { ok: true },
      {
        cryptoAttestations: [att(deriveTs)],
      },
    )
  const src = (ts: number, span: DerivedCryptoSource['span']): DerivedCryptoSource => ({
    sourceId: 'src',
    timestampMs: ts,
    ...(span === undefined ? {} : { span }),
  })
  const verify = (s: DerivedCryptoSource, r: HostTranscriptEntry) =>
    verifyDerivedCryptoBindingWitness(edge, 'h1', 'h2', [s], [r])

  it('rejects a derivation inside the straddling request span (bh-proof-14e6205d7-11 shape)', () => {
    // source [100,200], request [250,400] completion-stamped at 400, derive @300: the raw check passed.
    const v = verify(
      src(200, { sent: 100, done: 200 }),
      request(300, 400, { startedAt: 250, endedAt: 400 }),
    )
    assert.deepEqual(v, {
      ok: false,
      reason: 'derived_crypto_binding violated monotonic ordering.',
    })
  })

  it('rejects a derivation while the source exchange was still in flight', () => {
    const v = verify(
      src(100, { sent: 100, done: 350 }),
      request(300, 400, { startedAt: 400, endedAt: 450 }),
    )
    assert.equal(v.ok, false)
  })

  it('clean twin: a derivation strictly between the spans confirms', () => {
    const v = verify(
      src(200, { sent: 100, done: 200 }),
      request(220, 400, { startedAt: 250, endedAt: 400 }),
    )
    assert.equal(v.ok, true)
    assert.equal(v.ok && v.evidence.tDerive, 220)
  })

  it('fails closed on a malformed or one-sided span and on a span-less source against a spanned request', () => {
    const spanned = request(220, 400, { startedAt: 250, endedAt: 400 })
    assert.equal(verify(src(200, 'malformed'), spanned).ok, false)
    assert.equal(verify(src(200, undefined), spanned).ok, false)
    assert.equal(verify(src(200, { sent: 100, done: 200 }), request(220, 400, null)).ok, false)
    const inverted = request(220, 400, { startedAt: 400, endedAt: 250 })
    assert.equal(verify(src(200, { sent: 100, done: 200 }), inverted).ok, false)
  })

  it('a wholly untimed pair keeps the legacy clock order', () => {
    assert.equal(verify(src(200, 'unstamped'), request(300, 400, null)).ok, true)
    assert.equal(verify(src(200, undefined), request(300, 400, null)).ok, true)
    assert.equal(verify(src(200, 'unstamped'), request(500, 400, null)).ok, false)
  })
})

describe('1-hop signature provenance orders dagMintedCaps attestations before the terminal send', () => {
  const guard = (attTs: number, clock: Clock) => {
    const term = entry(
      'wh',
      400,
      clock,
      'POST',
      '/webhooks/settle',
      { ok: true },
      {
        cryptoAttestations: [
          {
            derivedFromCapabilityId: 'cap:salt',
            alg: 'HS256',
            artifactDigest: DIGEST,
            timestampMs: attTs,
          },
        ],
      },
    )
    term.step.requestHeaders = { 'content-type': 'application/json', 'x-signature': 'qa-canary' }
    return evaluateSignatureProvenanceGuard({
      normCls: 'webhook_forgery',
      hopCount: 1,
      verifiedEdgeCount: 0,
      singleHopProofOk: false,
      termEx: term,
      terminalCtrl: undefined,
      preChainControlIds: [],
      entriesById: byId(term),
      hasTermDerivedCrypto: false,
      dagMintedCaps: new Set(['cap:salt']),
    })
  }
  it('an attestation inside or at the start of the terminal span never counts', () => {
    assert.match(guard(300, { startedAt: 250, endedAt: 400 }) ?? '', /forged_signature_unproven/)
    assert.match(guard(250, { startedAt: 250, endedAt: 400 }) ?? '', /forged_signature_unproven/)
  })
  it('clean twin: an attestation before the terminal send counts (spanned and untimed)', () => {
    assert.equal(guard(220, { startedAt: 250, endedAt: 400 }), null)
    assert.equal(guard(300, null), null)
  })
})

describe('readback persistence orders write, readback and baselines by host spans', () => {
  const PATH = '/api/docs/d1'
  const base = (ts: number, clock: Clock, title = 'orig') =>
    entry('base', ts, clock, 'GET', PATH, { id: 'd1', title })
  const mut = entry(
    'mut',
    100,
    { startedAt: 100, endedAt: 300 },
    'PUT',
    PATH,
    { id: 'd1' },
    { entityId: 'd1' },
  )
  mut.step.requestJson = { title: 'x' }
  const rb = (ts: number, clock: Clock) =>
    entry('rb', ts, clock, 'GET', PATH, { id: 'd1', title: 'x' })
  const cleanRb = rb(350, { startedAt: 350, endedAt: 360 })

  it('clean twin: a baseline and readback strictly outside the write span bracket the delta', () => {
    const all = byId(base(10, { startedAt: 10, endedAt: 20 }), mut, cleanRb)
    assert.equal(hasBracketingBaselineDelta(cleanRb, mut, all), true)
    assert.equal(isBoundReadbackDelta(cleanRb, mut, all), true)
  })

  it('a readback overlapping the write span never witnesses it', () => {
    const straddle = rb(200, { startedAt: 200, endedAt: 400 })
    const all = byId(base(10, { startedAt: 10, endedAt: 20 }), mut, straddle)
    assert.equal(isBoundReadbackDelta(straddle, mut, all), false)
  })

  it('a baseline overlapping the write span never credits a delta', () => {
    const all = byId(base(90, { startedAt: 90, endedAt: 150 }), mut, cleanRb)
    assert.equal(hasBracketingBaselineDelta(cleanRb, mut, all), false)
    assert.equal(isBoundReadbackDelta(cleanRb, mut, all), false)
  })

  it('a read concurrent with the write that already shows the readback state vetoes the delta', () => {
    const seen = { ...base(150, { startedAt: 150, endedAt: 250 }, 'x'), exchangeId: 'seen' }
    const all = byId(base(10, { startedAt: 10, endedAt: 20 }), mut, seen, cleanRb)
    assert.equal(hasBracketingBaselineDelta(cleanRb, mut, all), false)
  })

  it('another actor write straddling the last baseline stays inside the sole-writer window', () => {
    const write = (clock: Clock, ts: number) =>
      entry('w', ts, clock, 'PUT', PATH, { id: 'd1' }, {}, 'bob')
    const b = base(10, { startedAt: 10, endedAt: 20 })
    assert.equal(
      isBoundReadbackDelta(
        cleanRb,
        mut,
        byId(b, mut, cleanRb, write({ startedAt: 5, endedAt: 30 }, 5)),
      ),
      false,
    )
    assert.equal(
      isBoundReadbackDelta(
        cleanRb,
        mut,
        byId(b, mut, cleanRb, write({ startedAt: 1, endedAt: 5 }, 1)),
      ),
      true,
    )
  })

  it('another actor write straddling the readback span stays inside the sole-writer window', () => {
    const write = (clock: Clock, ts: number) =>
      entry('w', ts, clock, 'PUT', PATH, { id: 'd1' }, {}, 'bob')
    const b = base(10, { startedAt: 10, endedAt: 20 })
    // cleanRb is [350, 360]; w starts at 355 (after cleanRb.timestampMs 350) while cleanRb is in flight.
    assert.equal(
      isBoundReadbackDelta(
        cleanRb,
        mut,
        byId(b, mut, cleanRb, write({ startedAt: 355, endedAt: 400 }, 355)),
      ),
      false,
    )
    assert.equal(
      isBoundReadbackDelta(
        cleanRb,
        mut,
        byId(b, mut, cleanRb, write({ startedAt: 370, endedAt: 400 }, 370)),
      ),
      true,
    )
  })

  it('a malformed target span fails closed in baseline bracketing and bound readback delta', () => {
    const b = base(10, { startedAt: 10, endedAt: 20 })
    const badMut = entry(
      'mut',
      100,
      { startedAt: 300, endedAt: 100 },
      'PUT',
      PATH,
      { id: 'd1' },
      { entityId: 'd1' },
    )
    badMut.step.requestJson = { title: 'x' }
    const all = byId(b, badMut, cleanRb)
    assert.equal(hasBracketingBaselineDelta(cleanRb, badMut, all), false)
    assert.equal(isBoundReadbackDelta(cleanRb, badMut, all), false)
  })
})

describe('check-host-order-window scans every kernel-manifest file for raw host-order comparisons (in-process main)', () => {
  const MONOLITH = 'src/server/fixture-kernel-monolith.ts'
  async function withRoot(
    manifest: string,
    pins: Record<string, number>,
    body: (root: string) => Promise<void>,
  ): Promise<void> {
    const root = mkdtempSync(join(tmpdir(), 'kovo-qa14e6205d7-'))
    const files: Record<string, string> = {
      'scripts/kernel-manifest.json': manifest,
      'scripts/host-order-window-baseline.json': `${JSON.stringify({ version: 1, description: 'fixture', sites: pins })}\n`,
      [MONOLITH]: [
        'type E = { timestampMs: number; seq: number }',
        'export const a = (p: E, q: E) => p.timestampMs < q.timestampMs',
        'export const b = (p: E, q: E) => p.seq < q.seq',
        'export const c = (p: E, q: E) => p.timestampMs === q.timestampMs',
      ].join('\n'),
    }
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), text)
      }
      await body(root)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  const run = (args: readonly string[]) => runCliInProcess(main, args)
  const manifest = JSON.stringify({ version: 1, files: [MONOLITH] })

  // c79 Move #7: a manifest file outside src/server/kernel is scanned for every order field, not timestamps only.
  it('flags unpinned raw timestamp and seq orderings in a manifest file outside src/server/kernel', async () => {
    await withRoot(manifest, {}, async root => {
      const r = await run(['--root', root, '--json'])
      assert.equal(r.status, 1, r.stderr)
      const report = JSON.parse(r.stdout) as {
        counts: Record<string, number>
        sites: { line: number }[]
      }
      assert.deepEqual(report.counts, { [MONOLITH]: 2 })
      assert.deepEqual(
        report.sites.map(s => s.line),
        [2, 3],
      )
    })
    await withRoot(manifest, { [MONOLITH]: 2 }, async root =>
      assert.equal((await run(['--root', root])).status, 0),
    )
  })

  it('fails closed on a malformed kernel manifest', async () => {
    await withRoot('{"version":1,"files":[]}', {}, async root => {
      const r = await run(['--root', root])
      assert.equal(r.status, 2)
      assert.match(r.stderr, /FAIL \[config\]/)
    })
  })

  it('the repo passes with zero raw timestamp sites left in crypto-forgery.ts', async () => {
    const r = await run(['--json'])
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as { ok: boolean; counts: Record<string, number> }
    assert.equal(report.ok, true)
    assert.equal(report.counts['src/server/kernel/invariants/crypto-forgery.ts'], undefined)
  })
})
