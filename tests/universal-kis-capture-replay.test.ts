/**
 * Lossless tenancy KIS capture (`tenancy_secondary_fk` / `priorRunGrants` parity): every tenancy-window premise the live
 * settlement hands the kernel (`originQuiesceProof`, `peerIsolation`, per-exchange `factLogSeq` / `evidenceInvalid` /
 * `attestedAuthHeaders`) survives live tap -> sanitize -> persist -> parse -> hydrate, so `evaluateSnapshot` replays
 * the exact live verdict at `$0` (confirmed AND rejected). Before this capture the premises dropped silently and the
 * replay of a window-vetoed attempt drifted (a quiesce / stale-generation / peer veto replayed as `confirmed`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { runGrantIsolationCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import {
  ANONYMOUS_READ_CASE,
  anonymousReadRound,
  type AnonymousReadEdits,
} from './helpers/anonymous-read-round.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
/** PGI E5: the run-grant custody a run with no bound fact log hands the KIS tap (unattested vault + identity). */
const NO_RUN_GRANT_CUSTODY = runGrantIsolationCustodyOf(undefined, '')

/** The confirming anonymous read under a quiesced broker window, every hop carrying its host stamps. */
function quiescedRead(edits: AnonymousReadEdits = {}): TenancyCanaryInput {
  const hops = ['setup', 'anon_setup', 'tenant_b_read', 'prb'] as const
  const stamped = hops.map((id, i) => {
    const attested = id === 'setup' || id === 'tenant_b_read' ? ['authorization'] : []
    return [id, { factLogSeq: 100 + i, attestedAuthHeaders: attested, ...edits[id] }]
  })
  return {
    ...anonymousReadRound(Object.fromEntries(stamped) as AnonymousReadEdits),
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 4,
      epochEnd: 5,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}

/** Live tenancy tap (the ONE production KIS wiring) into an in-memory store; returns the parsed persisted capsule. */
function persistLive(input: TenancyCanaryInput) {
  const rows: string[] = []
  const store: KisStoreLike & { event(): void } = {
    insertKernelInputSnapshot: row => {
      rows.push(inlineInsertedSnapshotJson(row))
      return {
        ...row,
        id: `kis-${rows.length}`,
        attemptIndex: rows.length,
        createdAt: new Date(0).toISOString(),
      }
    },
    event: () => undefined,
  }
  const taps = liveKernelKisTaps(
    () => liveKisSink(withKisReadBack(store), 'qa-run'),
    new Map<string, ResolvedPersona>(),
  )
  const verdict = judgeRecordedTenancy(input)
  taps.onTenancyCanaryEvaluated(input, verdict, NO_RUN_GRANT_CUSTODY, new Map())
  assert.equal(rows.length, 1, 'every tenancy evaluation persists exactly one capsule')
  const parsed = parseKernelInputSnapshot(rows[0]!)
  assert.ok(parsed, 'persisted tenancy capsule must parse')
  return { verdict, parsed, json: rows[0]! }
}

/** `$0` replay of the persisted capsule reproduces the live verdict exactly. */
function assertReplayParity(input: TenancyCanaryInput) {
  const live = persistLive(input)
  assert.equal(live.parsed.outcome, live.verdict.confirmed ? 'confirmed' : 'rejected')
  const replay = evaluateSnapshot(live.parsed)
  assert.ok(replay, 'tenancy capsules always have an offline hydrator')
  assert.deepEqual(
    { confirmed: replay.confirmed, rejectedBy: replay.rejectedBy, reason: replay.reason },
    {
      confirmed: live.verdict.confirmed,
      rejectedBy: live.verdict.rejectedBy,
      reason: live.verdict.reason,
    },
  )
  return live
}

/** A pre-fix capsule: the tenancy window premises and per-fact stamps were never written. */
function legacyCapsule(s: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const { peerIsolation: _p, originQuiesceProof: _q, ...claims } = s.claims
  return {
    ...s,
    claims,
    facts: s.facts.map(
      ({ factLogSeq: _s, evidenceInvalid: _e, attestedAuthHeaders: _a, ...f }) => f,
    ),
  }
}

test('the quiesced anonymous read confirms and replays confirmed', () => {
  const base = assertReplayParity(quiescedRead())
  assert.equal(base.verdict.confirmed, true, base.verdict.reason)
  const hydrated = hydrateTenancyCanaryInput(base.parsed)
  assert.deepEqual(hydrated.originQuiesceProof, quiescedRead().originQuiesceProof)
  assert.equal(hydrated.probeExchange.factLogSeq, 103)
  assert.deepEqual(hydrated.victimSetupExchange?.attestedAuthHeaders, ['authorization'])
})

for (const [name, input] of [
  [
    'an unquiesced broker origin window',
    { ...quiescedRead(), originQuiesceProof: { kind: 'unquiesced', reason: 'qa' } },
  ],
  ['a stale-generation probe', quiescedRead({ prb: { evidenceInvalid: 'stale_generation' } })],
] as const) {
  test(`${name} rejects live and replays the same reject (legacy capsule drifted)`, () => {
    const live = assertReplayParity(input)
    assert.equal(live.verdict.confirmed, false, `${name} must veto`)
    const legacy = evaluateSnapshot(legacyCapsule(live.parsed))
    assert.notEqual(
      legacy?.rejectedBy ?? null,
      live.verdict.rejectedBy,
      'the dropped premise is kernel-relevant',
    )
  })
}

test('a peer isolation claim round-trips verbatim (read by the kernel same-tenant peer gate)', () => {
  const live = assertReplayParity({ ...quiescedRead(), peerIsolation: true })
  assert.equal(live.parsed.claims.peerIsolation, true)
  assert.equal(hydrateTenancyCanaryInput(live.parsed).peerIsolation, true)
  assert.equal(hydrateTenancyCanaryInput(legacyCapsule(live.parsed)).peerIsolation, undefined)
})

test('priorRunGrants keep their host fact-log seq through capture (handle-veto run-wide order)', () => {
  const input = quiescedRead()
  const live = assertReplayParity({
    ...input,
    priorRunGrants: [
      { ...input.controlExchanges![0]!, exchangeId: 'prior_grant_1', factLogSeq: 7 },
    ],
  })
  const hydrated = hydrateTenancyCanaryInput(live.parsed)
  assert.deepEqual(
    hydrated.priorRunGrants.map(g => [g.exchangeId, g.factLogSeq]),
    [['prior_grant_1', 7]],
  )
})

test('captured capsules stay secret-free: persona credential header values never persist verbatim', () => {
  const { json, parsed } = persistLive(quiescedRead())
  for (const p of ANONYMOUS_READ_CASE.personas)
    assert.ok(!json.includes(p.headerValue), `capsule leaks ${p.handle}'s credential`)
  // Custody header NAMES are attestation metadata (not secrets) and stay verbatim for the fact builder.
  assert.ok(parsed.facts.some(f => (f.attestedAuthHeaders ?? []).length > 0))
})
