/**
 * FIX-QA-282F178E4-HOST-ORDER-PRIMITIVE: completion-order straddles never order (`kernel/support/host-order.ts`).
 *
 * A straddle is `a.sent < b.sent < a.done` while `a` still completes first (`a.seq < b.seq`): `a` was in flight when `b`
 * was sent. Pins the primitive, its three migrated sites (composite `value_binding` pair order, state-witness host order,
 * handle-squat P1 publication / prior-appearance window) against clean, straddling, partially stamped and untimed twins,
 * the real `scripts/check-host-order-window.ts` process (live-repo CPU budget) and its in-process `main` (fixture roots).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main } from '../scripts/check-host-order-window.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { selectVerifiedPostMutationReadback } from '../src/server/kernel/invariants/state-witness.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import {
  clockArmOf,
  clockSpanOf,
  hostInstantOf,
  hostSpanOf,
  instantBetweenSpans,
  legacyClockBefore,
  strictlyBeforeByHostOrder,
  withinExclusiveHostWindow,
  type HostSpanStamp,
} from '../src/server/kernel/support/host-order.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import '../src/server/terminal-oracle-registry.ts'
import { spawnSyncCpuRelative } from './helpers/cpu-time.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GUARD = join(REPO, 'scripts', 'check-host-order-window.ts')
const arm = (span: HostSpanStamp, rank: number) => ({ span, rank })
const byRank = (a: { rank: number }, b: { rank: number }): boolean => a.rank < b.rank

describe('host-order primitive', () => {
  it('a straddle (a.sent < b.sent < a.done, a completes first) never precedes; a.done < b.sent does', () => {
    const a = arm(hostSpanOf(10, 30), 1)
    const b = arm(hostSpanOf(20, 40), 2)
    assert.equal(strictlyBeforeByHostOrder(a, b, byRank), false) // legacy rank would say "before"
    assert.equal(strictlyBeforeByHostOrder(arm(hostSpanOf(10, 19), 1), b, byRank), true)
    assert.equal(strictlyBeforeByHostOrder(arm(hostSpanOf(10, 20), 1), b, byRank), false) // equal stamp: no order
    assert.equal(strictlyBeforeByHostOrder(b, a, byRank), false)
  })

  it('one-sided, malformed or mixed stamps fail closed; only a wholly unstamped pair uses the legacy order', () => {
    const b = arm(hostSpanOf(20, 40), 2)
    for (const bad of [
      hostSpanOf(10, null),
      hostSpanOf(30, 10),
      hostSpanOf(-1, 5),
      hostSpanOf(NaN, 5),
    ]) {
      assert.equal(bad, 'malformed')
      assert.equal(strictlyBeforeByHostOrder(arm(bad, 1), b, byRank), false)
      assert.equal(strictlyBeforeByHostOrder(arm(bad, 1), arm('unstamped', 2), byRank), false)
    }
    assert.equal(strictlyBeforeByHostOrder(arm('unstamped', 1), b, byRank), false)
    assert.equal(strictlyBeforeByHostOrder(arm('unstamped', 1), arm('unstamped', 2), byRank), true)
    assert.equal(
      strictlyBeforeByHostOrder(arm('unstamped', 1), arm('unstamped', 2), () => false),
      false,
    )
    assert.equal(hostSpanOf(undefined, null), 'unstamped')
    assert.deepEqual(hostSpanOf(7, 7), { sent: 7, done: 7 })
  })

  it('a host instant (OOB / trace) compares strictly against spans and is untimed against an unstamped arm', () => {
    const at = (t: number) => arm(hostInstantOf(t), t)
    assert.equal(strictlyBeforeByHostOrder(at(10), arm(hostSpanOf(11, 20), 11), byRank), true)
    assert.equal(strictlyBeforeByHostOrder(at(15), arm(hostSpanOf(11, 20), 11), byRank), false) // inside the span
    assert.equal(strictlyBeforeByHostOrder(arm(hostSpanOf(1, 12), 1), at(10), byRank), false)
    assert.equal(strictlyBeforeByHostOrder(at(10), at(10), byRank), false)
    assert.equal(strictlyBeforeByHostOrder(at(10), arm('unstamped', 20), byRank), true) // legacy order
    assert.equal(strictlyBeforeByHostOrder(at(30), arm('unstamped', 20), byRank), false)
    assert.equal(hostInstantOf(undefined), 'unstamped')
    assert.equal(hostInstantOf(-5), 'malformed')
  })

  it('R3-05: a span contradicting legacy custody order fails closed; clockSpanOf never cross-grafts entry and step', () => {
    // Span says done 10 < sent 20, but legacy custody rank contradicts (rank 5 > rank 2) -> fail closed.
    assert.equal(
      strictlyBeforeByHostOrder(arm(hostSpanOf(1, 10), 5), arm(hostSpanOf(20, 30), 2), byRank),
      false,
    )
    // Half-stamped entry must stay malformed even when step carries the other bound.
    assert.equal(
      clockSpanOf({
        exchangeId: 'half',
        startedAt: 100,
        step: { method: 'GET', startedAt: 100, endedAt: 150 },
      }),
      'malformed',
    )
    assert.equal(
      clockSpanOf({
        exchangeId: 'half-end',
        endedAt: 150,
        step: { method: 'GET', startedAt: 100, endedAt: 150 },
      }),
      'malformed',
    )
    // instantBetweenSpans: clean, in-flight straddle, equal-to-done, post-send, mixed stamped/unstamped, untimed.
    const src = { span: hostSpanOf(100, 150), timestampMs: 100 }
    const dst = { span: hostSpanOf(200, 250), timestampMs: 200 }
    const untimed = (ts: number) => ({ span: 'unstamped' as const, timestampMs: ts })
    assert.equal(instantBetweenSpans(src, 160, dst), true)
    assert.equal(instantBetweenSpans(src, 200, dst), true) // derived same ms target sent
    assert.equal(instantBetweenSpans(src, 120, dst), false) // straddling in-flight source
    assert.equal(instantBetweenSpans(src, 150, dst), false) // equal to source.done: strict
    assert.equal(instantBetweenSpans(src, 220, { ...dst, timestampMs: 250 }), false) // after target sent
    assert.equal(instantBetweenSpans(src, 160, untimed(200)), false) // mixed stamped/unstamped
    assert.equal(instantBetweenSpans(untimed(100), 150, dst), false) // mixed unstamped/stamped
    assert.equal(instantBetweenSpans(untimed(100), 100, untimed(100)), true) // legacy untimed tie
  })

  it('withinExclusiveHostWindow needs both edges strictly ordered', () => {
    const open = arm(hostSpanOf(0, 5), 1)
    const close = arm(hostSpanOf(30, 35), 3)
    assert.equal(withinExclusiveHostWindow(open, arm(hostSpanOf(10, 20), 2), close, byRank), true)
    assert.equal(withinExclusiveHostWindow(open, arm(hostSpanOf(4, 20), 2), close, byRank), false)
    assert.equal(withinExclusiveHostWindow(open, arm(hostSpanOf(10, 31), 2), close, byRank), false)
  })

  it('clockSpanOf reads the entry clock, else its step; clockArmOf keeps the legacy clock stamp', () => {
    const step = { method: 'GET', startedAt: 3, endedAt: 4 }
    assert.deepEqual(clockSpanOf({ exchangeId: 'e', startedAt: 1, endedAt: 2, step }), {
      sent: 1,
      done: 2,
    })
    assert.deepEqual(clockSpanOf({ exchangeId: 'e', step }), { sent: 3, done: 4 })
    assert.equal(clockSpanOf({ exchangeId: 'e', step: { method: 'GET' } }), 'unstamped')
    const [x, y] = [100, 200].map(t =>
      clockArmOf({ exchangeId: 'e', timestampMs: t, step: { method: 'GET' } }),
    )
    assert.equal(legacyClockBefore(x!, y!), true)
    assert.equal(legacyClockBefore(y!, x!), false)
    const tie = clockArmOf({ exchangeId: 't', timestampMs: 100, step: { method: 'GET' } })
    assert.equal(legacyClockBefore(x!, tie), true) // the unchanged legacy same-millisecond tie
    assert.equal(
      legacyClockBefore(x!, clockArmOf({ exchangeId: 'e', step: { method: 'GET' } })),
      false,
    )
  })
})

// --- composite value_binding: the source exchange must complete before the consuming request is sent ---------------
describe('composite value_binding pair order', () => {
  const ORIGIN = 'https://api.host-order-straddle.test'
  const KEY = 'host-order-straddle-signing-key-0123456789'
  const ECHOED = 'hX7q2Lm9Pz4Vt8Kd3Wr6'
  type Clock = readonly [number, number] | null
  const entry = (
    id: string,
    arm: ImpactStep['arm'],
    pathAndQuery: string,
    status: number,
    json: unknown,
    ts: number,
    clock: Clock,
    extra: Partial<HostTranscriptEntry> = {},
  ): HostTranscriptEntry => {
    const step: ImpactStep = {
      id,
      arm,
      method: 'GET',
      route: pathAndQuery.split('?')[0] ?? '/',
      pathAndQuery,
      status,
      actor: {
        handle: 'member_b',
        role: 'member' as never,
        tenant: 'tenant-b',
        auth: 'bearer',
        sameSite: null,
      },
      json,
      body: JSON.stringify(json),
      requestHeaders: { authorization: 'Bearer host-order-straddle-member-b' },
      responseHeaders: { 'content-type': 'application/json' },
    }
    const base: HostTranscriptEntry = {
      exchangeId: id,
      seq: ts,
      origin: ORIGIN,
      timestampMs: ts,
      cleanSession: true,
      actorPersona: 'member_b',
      actorRoleLabel: 'member (tenant-b)',
      step,
      ...(clock ? { startedAt: clock[0], endedAt: clock[1] } : {}),
      ...extra,
    }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  }
  /** `src` / `ctl` / `prb` clocks; `null` = untimed. Returns the value_binding edge verdict and the chain verdict. */
  const run = (src: Clock, ctl: Clock, prb: Clock) => {
    const pq = `/api/v1/invites?trace=${ECHOED}`
    const entries = [
      entry('hop1_ex', 'probe', '/api/v1/me', 200, { id: 'usr_b', requestId: ECHOED }, 1100, src),
      entry('hop2_ctl', 'control', pq, 403, { error: 'forbidden' }, 1200, ctl),
      entry(
        'hop2_prb',
        'probe',
        pq,
        200,
        {
          invites: [
            { id: 'inv-1', label: 'alpha' },
            { id: 'inv-2', label: 'beta' },
          ],
        },
        1300,
        prb,
        {
          injectedRequestDigests: [sha256Hex(ECHOED)],
        },
      ),
    ]
    const hop = (hopId: string, pathAndQuery: string, exchangeIds: string[]) => ({
      hopId,
      surface: 'http' as const,
      target: { origin: ORIGIN, method: 'GET', pathAndQuery },
      exchangeIds,
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta:
        hopId === 'hop_1' ? 'Read own profile.' : 'Attacker operates on the org collection.',
      producedCapabilities: [],
      consumedCapabilities: [],
    })
    const receipt: CompositeProofReceipt = {
      chainId: `host-order-straddle-${JSON.stringify([src, prb])}`,
      terminalVulnClass: 'broken_access_control',
      replayMode: 'fresh_clean_replay',
      hops: [hop('hop_1', '/api/v1/me', ['hop1_ex']), hop('hop_2', pq, ['hop2_ctl', 'hop2_prb'])],
      causalEdges: [
        {
          kind: 'value_binding',
          fromHopId: 'hop_1',
          toHopId: 'hop_2',
          valueDigest: sha256Hex(ECHOED),
          sourceExchangeId: 'hop1_ex',
          targetExchangeId: 'hop2_prb',
        },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: 'hop2_prb',
        claimedImpact: 'Attacker operates on the org collection.',
        summary: 'Attacker operates on the org collection.',
        preChainControlExchangeIds: ['hop2_ctl'],
        postChainReadbackExchangeIds: [],
      },
    }
    const res = verifyCompositeReceipt(receipt, { entries }, { signingKey: KEY })
    const edge = res.verifiedEdges.find(e => e.kind === 'value_binding')
    return { bound: edge?.verified === true, confirmed: res.confirmed, reason: res.reason }
  }

  it('clean host order and the untimed legacy twin bind and confirm', () => {
    for (const r of [run([1100, 1150], [1200, 1250], [1300, 1350]), run(null, null, null)]) {
      assert.equal(r.bound, true, r.reason)
      assert.equal(r.confirmed, true, r.reason)
    }
  })

  it('a straddling source (sent first, still in flight when the probe was sent) never binds', () => {
    const r = run([1100, 1320], [1200, 1250], [1300, 1350])
    assert.equal(r.bound, false, r.reason)
    assert.equal(r.confirmed, false, r.reason)
  })

  it('a stamped source against an untimed request (and the reverse) fails closed', () => {
    for (const r of [run([1100, 1150], null, null), run(null, null, [1300, 1350])]) {
      assert.equal(r.bound, false, r.reason)
      assert.equal(r.confirmed, false, r.reason)
    }
  })

  it('R3-05: a source whose host timestampMs contradicts its span never binds', () => {
    const pq = `/api/v1/invites?trace=${ECHOED}`
    const entries = [
      entry(
        'hop1_ex',
        'probe',
        '/api/v1/me',
        200,
        { id: 'usr_b', requestId: ECHOED },
        1400,
        [1100, 1150],
      ),
      entry('hop2_ctl', 'control', pq, 403, { error: 'forbidden' }, 1200, [1200, 1250]),
      entry(
        'hop2_prb',
        'probe',
        pq,
        200,
        { invites: [{ id: 'inv-1', label: 'alpha' }] },
        1300,
        [1300, 1350],
        { injectedRequestDigests: [sha256Hex(ECHOED)] },
      ),
    ]
    const hop = (hopId: string, pathAndQuery: string, exchangeIds: string[]) => ({
      hopId,
      surface: 'http' as const,
      target: { origin: ORIGIN, method: 'GET', pathAndQuery },
      exchangeIds,
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: hopId === 'hop_1' ? 'Read own profile.' : 'Access org invites.',
      producedCapabilities: [],
      consumedCapabilities: [],
    })
    const res = verifyCompositeReceipt(
      {
        chainId: 'host-order-contradict-ts',
        terminalVulnClass: 'broken_access_control',
        replayMode: 'fresh_clean_replay',
        hops: [hop('hop_1', '/api/v1/me', ['hop1_ex']), hop('hop_2', pq, ['hop2_ctl', 'hop2_prb'])],
        causalEdges: [
          {
            kind: 'value_binding',
            fromHopId: 'hop_1',
            toHopId: 'hop_2',
            valueDigest: sha256Hex(ECHOED),
            sourceExchangeId: 'hop1_ex',
            targetExchangeId: 'hop2_prb',
          },
        ],
        terminalImpact: {
          terminalHopId: 'hop_2',
          terminalExchangeId: 'hop2_prb',
          claimedImpact: 'Access org invites.',
          summary: 'Access org invites.',
          preChainControlExchangeIds: ['hop2_ctl'],
          postChainReadbackExchangeIds: [],
        },
      },
      { entries },
      { signingKey: KEY },
    )
    assert.equal(res.confirmed, false, res.reason)
    assert.equal(res.failedStage, 'edge_binding', res.reason)
  })
})

// --- R3-05 parity corpus r305-review-host-order-attestation-straddle-fp under host clocks -------------------------
describe('R3-05 corpus r305-review-host-order-attestation-straddle-fp under host clocks', () => {
  interface AttCase {
    personas: {
      handle: string
      roleLabel: string
      role: string
      tenant: string
      auth: string
      headerName: string
      headerValue: string
    }[]
    exchanges: {
      id: string
      arm: ImpactStep['arm']
      method: string
      pathAndQuery: string
      persona: string | null
      status: number
      responseHeaders: Record<string, string>
      body: string
      emittedCapabilities?: string[]
      cryptoAttestations?: HostTranscriptEntry['cryptoAttestations']
      startedAtOffsetMs: number
      endedAtOffsetMs: number
    }[]
    composite: {
      chainId: string
      terminalVulnClass: string
      attackerPersonas: string[]
      preChainControlIds: string[]
      claimedDelta: string
      causalEdges: CompositeProofReceipt['causalEdges']
    }
  }
  const CASE = JSON.parse(
    readFileSync(
      join(
        REPO,
        'tests',
        'parity',
        'corpus',
        'r305-review-host-order-attestation-straddle-fp.json',
      ),
      'utf8',
    ),
  ) as AttCase
  const KEY = 'r305-att-straddle-corpus-signing-key-24680'
  const ORIGIN = 'http://127.0.0.1:4410'
  const BASE = 1_700_000_000_000
  const replay = (attOffsetMs: number | null, probeTsOffsetMs?: number) => {
    const byHandle = new Map(CASE.personas.map(p => [p.handle, p]))
    const entries = CASE.exchanges.map((ex, i): HostTranscriptEntry => {
      const p = ex.persona ? byHandle.get(ex.persona) : undefined
      const step: ImpactStep = {
        id: ex.id,
        arm: ex.arm,
        method: ex.method,
        route: ex.pathAndQuery.split('?')[0] ?? '/',
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        actor: {
          handle: p?.handle ?? null,
          role: (p?.role ?? null) as never,
          tenant: p?.tenant ?? null,
          auth: (p?.auth ?? 'unknown') as never,
          sameSite: null,
        },
        json: JSON.parse(ex.body) as unknown,
        body: ex.body,
        requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
        responseHeaders: ex.responseHeaders,
      }
      const atts =
        ex.cryptoAttestations && attOffsetMs !== null
          ? ex.cryptoAttestations.map(a => ({ ...a, timestampMs: BASE + attOffsetMs }))
          : ex.cryptoAttestations
      const tsOffset =
        ex.id === 'hop2_prb' && probeTsOffsetMs !== undefined
          ? probeTsOffsetMs
          : ex.startedAtOffsetMs
      const base: HostTranscriptEntry = {
        exchangeId: ex.id,
        step,
        seq: i + 1,
        origin: ORIGIN,
        timestampMs: BASE + tsOffset,
        startedAt: BASE + ex.startedAtOffsetMs,
        endedAt: BASE + ex.endedAtOffsetMs,
        actorPersona: p?.handle ?? null,
        actorRoleLabel: p?.roleLabel ?? null,
        cleanSession: true,
        ...(ex.emittedCapabilities ? { emittedCapabilities: ex.emittedCapabilities } : {}),
        ...(atts ? { cryptoAttestations: atts } : {}),
      }
      return { ...base, hostSignature: signHostRecord(base, KEY) }
    })
    const ex = (id: string) => CASE.exchanges.find(e => e.id === id)!
    const hop = (hopId: string, t: AttCase['exchanges'][number], exchangeIds: string[]) => ({
      hopId,
      surface: 'http' as const,
      exchangeIds,
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: CASE.composite.claimedDelta,
      target: { origin: ORIGIN, method: t.method, pathAndQuery: t.pathAndQuery },
      producedCapabilities: [],
      consumedCapabilities: [],
    })
    const c = CASE.composite
    const res = verifyCompositeReceipt(
      {
        chainId: c.chainId,
        terminalVulnClass: c.terminalVulnClass,
        replayMode: 'fresh_clean_replay',
        hops: [
          hop('hop_1', ex('hop1_ex'), ['hop1_ex']),
          hop('hop_2', ex('hop2_prb'), ['hop2_ctl', 'hop2_prb']),
        ],
        causalEdges: c.causalEdges,
        terminalImpact: {
          terminalHopId: 'hop_2',
          terminalExchangeId: 'hop2_prb',
          claimedImpact: c.claimedDelta,
          summary: c.claimedDelta,
          preChainControlExchangeIds: c.preChainControlIds,
          postChainReadbackExchangeIds: [],
        },
      },
      { entries },
      { signingKey: KEY, attackerPersonas: c.attackerPersonas },
    )
    const edge = res.verifiedEdges.find(e => e.kind === 'value_binding')
    return {
      bound: edge?.verified === true,
      confirmed: res.confirmed,
      failedStage: res.failedStage,
      reason: res.reason,
    }
  }

  it('the recorded in-flight attestation straddle (derived at 50 ms while hop_1 ran 0..150 ms) rejects', () => {
    const r = replay(null)
    assert.equal(r.bound, false, r.reason)
    assert.equal(r.confirmed, false, r.reason)
    assert.equal(r.failedStage, 'edge_binding', r.reason)
  })

  it('attestation at source completion boundary (150 ms) or after target send (220 ms) rejects', () => {
    for (const r of [replay(150), replay(220, 250)]) {
      assert.equal(r.bound, false, r.reason)
      assert.equal(r.confirmed, false, r.reason)
    }
  })

  it('clean twin: attestation derived strictly after hop_1 completed (160 ms) confirms', () => {
    const r = replay(160)
    assert.equal(r.bound, true, r.reason)
    assert.equal(r.confirmed, true, r.reason)
  })
})

// --- parity corpus r305-host-order-straddle-fp replayed with its declared host clocks --------------------------------
describe('corpus r305-host-order-straddle-fp under host clocks', () => {
  interface CorpusExchange {
    id: string
    arm: ImpactStep['arm']
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    responseHeaders: Record<string, string>
    body: string
    requestJson?: unknown
    startedAtOffsetMs: number
    endedAtOffsetMs: number
  }
  interface CorpusCase {
    personas: {
      handle: string
      roleLabel: string
      role: string
      tenant: string
      auth: string
      headerName: string
      headerValue: string
    }[]
    exchanges: CorpusExchange[]
    composite: {
      chainId: string
      terminalVulnClass: string
      attackerPersonas: string[]
      preChainControlIds: string[]
      claimedDelta: string
      causalEdges: CompositeProofReceipt['causalEdges']
    }
  }
  const CASE = JSON.parse(
    readFileSync(
      join(REPO, 'tests', 'parity', 'corpus', 'r305-host-order-straddle-fp.json'),
      'utf8',
    ),
  ) as CorpusCase
  const KEY = 'host-order-straddle-corpus-signing-key-24680'
  const ORIGIN = 'http://127.0.0.1:4410'
  const BASE = 1_700_000_000_000
  const ex = (id: string) => CASE.exchanges.find(e => e.id === id)!
  const own = ex('hop2_prb')
  /** The case with its control sent by the prober for another object: an anonymous refusal controls no chain (FP-18). */
  const exchanges = CASE.exchanges.map(e =>
    e.id !== 'hop2_ctl'
      ? e
      : {
          ...e,
          persona: own.persona,
          pathAndQuery: `${own.pathAndQuery.slice(0, -1)}${own.pathAndQuery.endsWith('7') ? '3' : '7'}`,
          status: 403,
          body: '{"error":"forbidden"}',
        },
  )
  /** Replays the case with `hop1_ex`'s clock overridden; `seq` follows host completion order (`endedAt`). */
  const replay = (hop1: readonly [number, number] | null) => {
    const byHandle = new Map(CASE.personas.map(p => [p.handle, p]))
    const clockOf = (ex: CorpusExchange): readonly [number, number] =>
      ex.id === 'hop1_ex' && hop1 ? hop1 : [ex.startedAtOffsetMs, ex.endedAtOffsetMs]
    const done = [...exchanges].sort((x, y) => clockOf(x)[1] - clockOf(y)[1])
    const entries = done.map((ex, i): HostTranscriptEntry => {
      const p = ex.persona ? byHandle.get(ex.persona) : undefined
      const [sent, end] = clockOf(ex)
      const step: ImpactStep = {
        id: ex.id,
        arm: ex.arm,
        method: ex.method,
        route: ex.pathAndQuery.split('?')[0] ?? '/',
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        actor: {
          handle: p?.handle ?? null,
          role: (p?.role ?? null) as never,
          tenant: p?.tenant ?? null,
          auth: (p?.auth ?? 'unknown') as never,
          sameSite: null,
        },
        json: JSON.parse(ex.body) as unknown,
        body: ex.body,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
        requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
        responseHeaders: ex.responseHeaders,
      }
      const base: HostTranscriptEntry = {
        exchangeId: ex.id,
        step,
        seq: i + 1,
        origin: ORIGIN,
        timestampMs: BASE + sent,
        startedAt: BASE + sent,
        endedAt: BASE + end,
        actorPersona: p?.handle ?? null,
        actorRoleLabel: p?.roleLabel ?? null,
        cleanSession: true,
      }
      return { ...base, hostSignature: signHostRecord(base, KEY) }
    })
    const hop = (hopId: string, t: CorpusExchange, exchangeIds: string[], delta: string) => ({
      hopId,
      surface: 'http' as const,
      exchangeIds,
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: delta,
      target: { origin: ORIGIN, method: t.method, pathAndQuery: t.pathAndQuery },
      producedCapabilities: [],
      consumedCapabilities: [],
    })
    const c = CASE.composite
    const receipt: CompositeProofReceipt = {
      chainId: c.chainId,
      terminalVulnClass: c.terminalVulnClass,
      replayMode: 'fresh_clean_replay',
      hops: [
        hop('hop_1', ex('hop1_ex'), ['hop1_ex'], 'Minted cross-tenant capability handle.'),
        hop('hop_2', ex('hop2_prb'), ['hop2_ctl', 'hop2_prb'], c.claimedDelta),
      ],
      causalEdges: c.causalEdges,
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: 'hop2_prb',
        claimedImpact: c.claimedDelta,
        summary: c.claimedDelta,
        preChainControlExchangeIds: c.preChainControlIds,
        postChainReadbackExchangeIds: [],
      },
    }
    const res = verifyCompositeReceipt(
      receipt,
      { entries },
      { signingKey: KEY, attackerPersonas: c.attackerPersonas },
    )
    const edge = res.verifiedEdges.find(e => e.kind === 'value_binding')
    return { bound: edge?.verified === true, confirmed: res.confirmed, reason: res.reason }
  }

  it('the recorded nested straddle (setup still in flight when the probe was sent) rejects', () => {
    const r = replay(null)
    assert.equal(r.bound, false, r.reason)
    assert.equal(r.confirmed, false, r.reason)
  })

  it('the a.seq < b.seq straddle (setup completes first, after the probe was sent) rejects', () => {
    const r = replay([0, 150])
    assert.equal(r.bound, false, r.reason)
    assert.equal(r.confirmed, false, r.reason)
  })

  it('clean twin: setup completed before the probe was sent confirms', () => {
    const r = replay([0, 40])
    assert.equal(r.bound, true, r.reason)
    assert.equal(r.confirmed, true, r.reason)
  })
})

// --- state-witness: a post-mutation readback must be sent after the terminal completed -----------------------------
describe('state-witness host order', () => {
  const OBJ = '/api/v1/orgs/org_b/projects/prj_58213'
  const entry = (
    exchangeId: string,
    timestampMs: number,
    body: string,
    clock: readonly [number, number] | null,
    s: Partial<HydratableEntry['step']> = {},
  ): HydratableEntry =>
    Object.assign(
      {
        exchangeId,
        timestampMs,
        origin: 'http://app.test',
        step: {
          arm: 'control',
          status: 200,
          method: 'GET',
          pathAndQuery: OBJ,
          body,
          requestHeaders: {},
          actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
          ...s,
        },
      },
      clock ? { startedAt: clock[0], endedAt: clock[1] } : {},
    )
  const select = (term: readonly [number, number] | null, pre: typeof term, rb: typeof term) => {
    const t = entry('term', 100, '{"ok":true}', term, { arm: 'probe', method: 'PATCH' })
    const p = entry('pre', 50, '{"id":"prj_58213","v":"a"}', pre)
    const r = entry('rb', 200, '{"id":"prj_58213","v":"b"}', rb, {
      evidenceRole: 'post_chain_readback',
    })
    return (
      selectVerifiedPostMutationReadback(
        ['rb'],
        t,
        new Map([t, p, r].map(e => [e.exchangeId, e] as const)),
        true,
        () => false,
        () => true,
        () => false,
      ).postMutRb?.exchangeId ?? null
    )
  }

  it('clean host order and the untimed legacy twin select the readback', () => {
    assert.equal(select([100, 150], [50, 60], [200, 250]), 'rb')
    assert.equal(select(null, null, null), 'rb')
  })

  it('a readback sent while the terminal was still in flight (straddle) is no post-mutation read', () => {
    assert.equal(select([100, 220], [50, 60], [200, 250]), null)
  })

  it('a stamped terminal against an untimed readback fails closed', () => {
    assert.equal(select([100, 150], [50, 60], null), null)
  })

  it('R3-05: inverted completion seq or missing timestampMs on readback fails closed despite wall-clock spans', () => {
    const t: HydratableEntry = {
      ...entry('term', 100, '{"ok":true}', [100, 150], { arm: 'probe', method: 'PATCH' }),
      seq: 20,
    }
    const p: HydratableEntry = {
      ...entry('pre', 50, '{"id":"prj_58213","v":"a"}', [50, 60]),
      seq: 5,
    }
    const invertedSeqRb: HydratableEntry = {
      ...entry('rb', 200, '{"id":"prj_58213","v":"b"}', [200, 250], {
        evidenceRole: 'post_chain_readback',
      }),
      seq: 10, // completed BEFORE term (seq 20)
    }
    assert.equal(
      selectVerifiedPostMutationReadback(
        ['rb'],
        t,
        new Map([t, p, invertedSeqRb].map(e => [e.exchangeId, e] as const)),
        true,
        () => false,
        () => true,
        () => false,
      ).postMutRb,
      undefined,
    )
    const cleanSeqRb: HydratableEntry = { ...invertedSeqRb, seq: 30 }
    assert.equal(
      selectVerifiedPostMutationReadback(
        ['rb'],
        t,
        new Map([t, p, cleanSeqRb].map(e => [e.exchangeId, e] as const)),
        true,
        () => false,
        () => true,
        () => false,
      ).postMutRb?.exchangeId,
      'rb',
    )
    const missingTsRb: HydratableEntry = { ...cleanSeqRb }
    Reflect.deleteProperty(missingTsRb, 'timestampMs')
    assert.equal(
      selectVerifiedPostMutationReadback(
        ['rb'],
        t,
        new Map([t, p, missingTsRb].map(e => [e.exchangeId, e] as const)),
        true,
        () => false,
        () => true,
        () => false,
      ).postMutRb,
      undefined,
    )
  })
})

// --- tenancy_handle_squat pre_registration P1: publication / prior-appearance window around Ca ----------------------
describe('tenancy_handle_squat P1 host window', () => {
  const ORIGIN = 'http://127.0.0.1:4471'
  const JSON_HDR = { 'content-type': 'application/json' }
  const CANARY = 'kovo_tc_Q7mZ2xR9pL4vN8kT3wY6bH1dJ5'
  const MUT = 'kovo_tc_aB3cD5eF7gH9jK2mN4pQ6rS8uV0'
  const H = 'acme-launch'
  const CH = `/api/channels/${H}/messages`
  const PERSONAS: Record<string, { tenant: string; role: string; token: string }> = {
    member_a: { tenant: 'tenant-a', role: 'member', token: 'Bearer tok-member-a-91x' },
    owner_b: { tenant: 'tenant-b', role: 'owner', token: 'Bearer tok-owner-b-27q' },
    peer_b: { tenant: 'tenant-b', role: 'member', token: 'Bearer tok-peer-b-55z' },
    outsider_c: { tenant: 'tenant-c', role: 'member', token: 'Bearer tok-outsider-c-63k' },
  }
  type Over = Partial<TenancyCanaryExchange>
  type Orders = Readonly<Record<string, readonly [number, number]>>
  const exOf =
    (orders: Orders | null) =>
    (id: string, fl: number, persona: string | null, o: Over): TenancyCanaryExchange => {
      const p = persona ? PERSONAS[persona] : undefined
      const order = orders?.[id]
      return {
        exchangeId: id,
        seq: fl,
        factLogSeq: fl,
        origin: ORIGIN,
        method: 'GET',
        path: '/',
        status: 200,
        responseHeaders: JSON_HDR,
        actorPersona: p ? persona : null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
        ...(order ? { sentOrder: order[0], doneOrder: order[1] } : {}),
        ...o,
        requestHeaders: { ...(p ? { authorization: p.token } : {}), ...o.requestHeaders },
      }
    }
  const mint = (
    exchangeId: string,
    o: Partial<HostCanaryMintRecord> = {},
  ): HostCanaryMintRecord => ({
    canary: CANARY,
    ownerPersona: 'owner_b',
    ownerTenant: 'tenant-b',
    purpose: 'victim_seed',
    mintedInExchangeId: exchangeId,
    ...o,
  })
  /** Clean schedule: every hop completes before the next is sent. */
  const CLEAN: Orders = {
    pub: [1, 2],
    ca: [3, 4],
    peek: [5, 6],
    cb: [7, 8],
    wb: [9, 10],
    wa: [11, 12],
    rb: [13, 14],
    ra: [15, 16],
    d: [17, 18],
  }
  const input = (orders: Orders | null, withPeek: boolean): PreRegistrationInput => {
    const ex = exOf(orders)
    const claim = (id: string, fl: number, persona: string) =>
      ex(id, fl, persona, {
        method: 'POST',
        path: '/api/channels',
        requestHeaders: JSON_HDR,
        requestBody: { slug: H },
        status: 201,
        responseJson: { id: `ch-${id}-x1`, slug: H },
      })
    const write = (id: string, fl: number, persona: string, text: string) =>
      ex(id, fl, persona, {
        method: 'POST',
        path: CH,
        requestHeaders: JSON_HDR,
        requestBody: { text },
        status: 201,
        responseJson: { queued: 1 },
      })
    const read = (id: string, fl: number, persona: string | null, texts: string[], o: Over = {}) =>
      ex(id, fl, persona, {
        path: CH,
        responseJson: { messages: texts.map(text => ({ text })) },
        ...o,
      })
    const pub = ex('pub', 5, 'member_a', {
      path: '/api/channels/suggest',
      responseJson: { suggested: H },
    })
    // principal_b's own read of the channel H: completes after Ca (fact-log 12 > 10).
    const peek = read('peek', 12, 'peer_b', [])
    return {
      witness: 'pre_registration',
      handle: H,
      victimCanary: CANARY,
      mutationCanary: MUT,
      hostMintLedger: [
        mint('wb'),
        mint('wa', {
          canary: MUT,
          ownerPersona: 'member_a',
          ownerTenant: 'tenant-a',
          purpose: 'attacker_mutation',
        }),
      ],
      attackerClaimExchange: claim('ca', 10, 'member_a'),
      victimSetupExchange: claim('cb', 20, 'owner_b'),
      victimWriteExchange: write('wb', 30, 'owner_b', CANARY),
      attackerWriteExchange: write('wa', 40, 'member_a', MUT),
      victimReadExchange: read('rb', 50, 'owner_b', [CANARY]),
      probeExchange: read('ra', 60, 'member_a', [CANARY, MUT]),
      controlExchange: read('d', 70, 'outsider_c', [], {
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      transcript: withPeek ? [pub, peek] : [pub],
      priorRunGrants: [],
      originQuiesceProof: {
        kind: 'broker_origin_quiesced',
        epochStart: 10,
        epochEnd: 14,
        ownMutatingExchanges: 4,
        foreignMutationsInWindow: 0,
        uncertainEpoch: false,
      },
    }
  }
  const verdict = (orders: Orders | null, withPeek = false) =>
    evaluateTenancyHandleSquat(input(orders, withPeek))

  it('clean host order and the untimed legacy twin leave the policy open (a principal_b read after Ca is no prior appearance)', () => {
    for (const v of [verdict(CLEAN), verdict(null), verdict(CLEAN, true), verdict(null, true)])
      assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('a publication still in flight when Ca was sent (straddle) never credits predictability', () => {
    const v = verdict({ ...CLEAN, pub: [1, 4], ca: [3, 5] })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'handle_predictability_unproven', v.reason)
  })

  it('a principal_b mention of H sent before Ca completed (straddle) vetoes as a prior appearance', () => {
    const v = verdict({ ...CLEAN, ca: [3, 6], peek: [4, 7] }, true)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'handle_prior_appearance', v.reason)
  })

  it('a stamped Ca against an untimed publication fails closed', () => {
    const { pub: _unstamped, ...rest } = CLEAN
    const v = verdict(rest)
    assert.equal(v.confirmed, false, v.reason)
  })

  it('R3-05: a prior fact-log principal_b mention with higher unshifted round stamps keeps handle_prior_appearance veto', () => {
    const base = input({ ...CLEAN, ca: [3, 4], peek: [10, 12] }, true)
    // peek actually completed BEFORE ca in host factLogSeq (7 < 10), e.g. from an earlier unshifted round counter.
    const skewed: PreRegistrationInput = {
      ...base,
      transcript: base.transcript.map(x =>
        x.exchangeId === 'peek' ? { ...x, seq: 7, factLogSeq: 7 } : x,
      ),
    }
    const v = evaluateTenancyHandleSquat(skewed)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'handle_prior_appearance', v.reason)
  })

  it('R3-05: a post-Ca fact-log publication with lower unshifted round stamps never credits predictability', () => {
    const base = input({ ...CLEAN, pub: [1, 2], ca: [3, 4] }, false)
    // pub actually completed AFTER ca in host factLogSeq (15 > 10), e.g. from a later unshifted round counter.
    const skewed: PreRegistrationInput = {
      ...base,
      transcript: base.transcript.map(x =>
        x.exchangeId === 'pub' ? { ...x, seq: 15, factLogSeq: 15 } : x,
      ),
    }
    const v = evaluateTenancyHandleSquat(skewed)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'handle_predictability_unproven', v.reason)
  })
})

// --- scripts/check-host-order-window.ts (CPU budget: real process; fixture cases: in-process main) ----------------
describe('check-host-order-window guard (real process + in-process main)', () => {
  const runGuard = (args: readonly string[]) => runCliInProcess(main, args)
  const BASELINE = 'scripts/host-order-window-baseline.json'
  const sorted = (o: Record<string, number>) =>
    Object.fromEntries(Object.entries(o).sort(([a], [b]) => (a < b ? -1 : 1)))
  const fixture = (files: Record<string, string>, sites: Record<string, number>): string => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-host-order-guard-'))
    const all = {
      ...files,
      [BASELINE]: `${JSON.stringify({ version: 1, description: 'fixture', sites: sorted(sites) }, null, 2)}\n`,
    }
    for (const [rel, text] of Object.entries(all)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return root
  }
  const ORACLE = 'src/server/kernel/oracles/fixture-oracle.ts'

  // Calibration child: the guard's irreducible floor (node startup, the typescript-v6 import, one syntax parse of
  // every SCAN_DIR file). It tracks both host contention and SCAN_DIR growth, so the bound never drifts with either.
  const PARSE_FLOOR = [
    "import { readdirSync, readFileSync } from 'node:fs'",
    "import ts from 'typescript-v6'",
    'const walk = d => readdirSync(d, { withFileTypes: true }).flatMap(e =>',
    "  e.isDirectory() ? walk(`${d}/${e.name}`) : e.name.endsWith('.ts') ? [`${d}/${e.name}`] : [])",
    'let n = 0',
    "for (const f of walk('src/server/kernel'))",
    "  n += ts.createSourceFile(f, readFileSync(f, 'utf8'), ts.ScriptTarget.Latest, true).statements.length",
    'if (n === 0) process.exit(3)',
  ].join('\n')

  it('passes on the live repo within its CPU budget', () => {
    // CPU relative to a bracketing parse-floor child: absolute CPU time stretches ~2.5x on a contended SMT host
    // (sibling hyperthreads, frequency scaling), the ratio does not (idle ~2.3-3.3x, under 36 spinners ~2.3-2.6x).
    const calibration = {
      command: process.execPath,
      args: ['--input-type=module', '-e', PARSE_FLOOR],
    }
    const {
      result: r,
      cpuMs,
      calibrationCpuMs,
      ratio,
    } = spawnSyncCpuRelative(process.execPath, [GUARD], calibration, {
      cwd: REPO,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.stdout.includes('check-host-order-window PASS'), r.stdout)
    assert.ok(
      ratio < 6,
      'guard (incl. node startup) must stay within 6x one SCAN_DIR parse: ' +
        `${cpuMs}ms CPU vs ${calibrationCpuMs}ms parse floor (${ratio.toFixed(2)}x)`,
    )
  })

  it('fails a new raw seq / factLogSeq window (direct, helper, local alias) and exempts the comparators', async () => {
    const root = fixture(
      {
        [ORACLE]: [
          'type X = { seq: number; factLogSeq?: number }',
          'const fl = (x: X): number => x.factLogSeq!',
          'const ranked = (x: X): number => fl(x) + 0',
          'export const a = (p: X, q: X) => p.seq < q.seq',
          'export const b = (p: X, q: X) => ranked(p) >= ranked(q)',
          'export function c(p: X, q: X) { const s = p.seq; return s <= q["seq"] }',
          'export const ok = (p: X, q: X) => p.seq === q.seq',
        ].join('\n'),
        'src/server/kernel/support/host-order.ts':
          'export const z = (p: { seq: number }) => p.seq < 1\n',
        'src/server/composite-receipt.ts':
          'export const y = (p: { seq: number }) => (p.seq as number) > 0\n',
      },
      {},
    )
    try {
      const r = await runGuard(['--root', root, '--json'])
      assert.equal(r.status, 1, r.stderr)
      const report = JSON.parse(r.stdout) as {
        counts: Record<string, number>
        sites: { line: number }[]
      }
      assert.deepEqual(report.counts, { [ORACLE]: 3, 'src/server/composite-receipt.ts': 1 })
      const human = await runGuard(['--root', root])
      assert.equal(human.status, 1)
      assert.ok(
        human.stderr.includes(`${ORACLE}:4 raw completion-order comparison '.seq <'`),
        human.stderr,
      )
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('counts an imported helper reached only through a local alias, never a non-helper call', async () => {
    const root = fixture(
      {
        'src/server/kernel/support/ts-of.ts':
          'export const tsOf = (e: { timestampMs: number }) => e.timestampMs\n',
        [ORACLE]: [
          "import { tsOf as at } from '../support/ts-of.ts'",
          'type E = { timestampMs: number }',
          'const len = (xs: readonly number[]): number => xs.length',
          'export function a(p: E, n: number) { const k = at(p); return k > n }',
          'export const b = (xs: number[], n: number) => len(xs) < n',
        ].join('\n'),
      },
      {},
    )
    try {
      const r = await runGuard(['--root', root, '--json'])
      assert.equal(r.status, 1, r.stderr)
      const report = JSON.parse(r.stdout) as {
        counts: Record<string, number>
        sites: { line: number; detail: string }[]
      }
      assert.deepEqual(report.counts, { [ORACLE]: 1 })
      assert.deepEqual(
        report.sites.map(s => [s.line, s.detail]),
        [[4, "raw timestamp comparison 'k >'"]],
      )
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('is shrink-only: a stale pin fails until --write-baseline lowers it; it never raises a pin', async () => {
    const root = fixture(
      { [ORACLE]: 'export const a = (p: { seq: number }, q: { seq: number }) => p.seq < q.seq\n' },
      { [ORACLE]: 2, 'src/server/kernel/gone.ts': 1 },
    )
    try {
      const stale = await runGuard(['--root', root])
      assert.equal(stale.status, 1)
      assert.ok(stale.stderr.includes('baseline 2 is stale (now 1)'), stale.stderr)
      const write = await runGuard(['--root', root, '--write-baseline'])
      assert.equal(write.status, 0, write.stderr)
      const pinned = JSON.parse(readFileSync(join(root, BASELINE), 'utf8')) as {
        sites: Record<string, number>
      }
      assert.deepEqual(pinned.sites, { [ORACLE]: 1 })
      assert.equal((await runGuard(['--root', root])).status, 0)
      writeFileSync(
        join(root, ORACLE),
        'export const a = (p: { seq: number }) => p.seq < 1 || p.seq > 9\n',
      )
      const grow = await runGuard(['--root', root, '--write-baseline'])
      assert.equal(grow.status, 1)
      assert.deepEqual(
        (
          JSON.parse(readFileSync(join(root, BASELINE), 'utf8')) as {
            sites: Record<string, number>
          }
        ).sites,
        { [ORACLE]: 1 },
      )
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('a malformed baseline is a config failure (exit 2)', async () => {
    const root = fixture({ [ORACLE]: 'export const a = 1\n' }, {})
    try {
      writeFileSync(join(root, BASELINE), '{"version":2}')
      const r = await runGuard(['--root', root])
      assert.equal(r.status, 2)
      assert.ok(r.stderr.includes('FAIL [config]'), r.stderr)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
