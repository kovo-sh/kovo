/**
 * Lossless tenancy KIS capture (`tenancy_secondary_fk` / `priorRunGrants` parity): every tenancy-window premise the live
 * settlement hands the kernel (`originQuiesceProof`, `peerIsolation`, per-exchange `factLogSeq` / `evidenceInvalid` /
 * `attestedAuthHeaders`) survives live tap -> sanitize -> persist -> parse -> hydrate, so `evaluateSnapshot` replays
 * the exact live verdict at `$0` (confirmed AND rejected). Before this capture the premises dropped silently and the
 * replay of a window-vetoed attempt drifted (a quiesce / stale-generation / peer veto replayed as `confirmed`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import { runGrantIsolationCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'
/** PGI E5: the run-grant custody a run with no bound fact log hands the KIS tap (unattested vault + identity). */
const NO_RUN_GRANT_CUSTODY = runGrantIsolationCustodyOf(undefined, '')

/** A tenancy evaluation with no binding claims (the tap still carries a sealed, empty ledger). */
const NO_BINDING_LEDGER = sealHostBindingLedger({
  kind: 'replay',
  recorded: { entries: [], refusals: [], principals: [] },
})

const CORPUS = join(
  import.meta.dirname,
  'parity',
  'corpus',
  'r305-c60-secondary-fk-write-straddle-fp.json',
)
const ORIGIN = 'http://127.0.0.1:4410'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/
/** Strictly sequential host stamps: the clean twin of the corpus pin (the victim team move lands after every arm). */
const STAMPS: Readonly<Record<string, readonly [number, number]>> = {
  victim_teams: [10, 20],
  attacker_teams: [30, 40],
  before_tasks: [60, 70],
  prb: [80, 90],
  after_tasks: [100, 110],
  anon: [120, 130],
  move_team_303: [135, 140],
}

interface CorpusCase {
  personas: Array<{
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }>
  exchanges: Array<{
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    responseHeaders: Record<string, string>
    body: string
    requestJson?: unknown
  }>
}
const corpus = JSON.parse(readFileSync(CORPUS, 'utf8')) as CorpusCase

function exchanges(): TenancyCanaryExchange[] {
  return corpus.exchanges.map((ex, i) => {
    const p = ex.persona ? corpus.personas.find(x => x.handle === ex.persona) : undefined
    const ho = STAMPS[ex.id]
    return {
      exchangeId: ex.id,
      seq: i + 1,
      factLogSeq: 100 + i,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      query: {},
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      attestedAuthHeaders: p ? [p.headerName] : [],
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      ...(ex.body ? { responseJson: JSON.parse(ex.body) as unknown } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
}

/** The live `secondary_fk_write` settlement input (quiesced broker window), with an optional per-arm / input edit. */
function secondaryFkInput(
  edit: (xs: TenancyCanaryExchange[]) => Partial<TenancyCanaryInput> = () => ({}),
): TenancyCanaryInput {
  const xs = exchanges()
  const get = (id: string) => xs.find(x => x.exchangeId === id)!
  const anchor = get('victim_teams'),
    probe = get('prb')
  const mutationCanary = CANARY_RE.exec(JSON.stringify(probe.requestBody))![0]
  const cited = new Set(['victim_teams', 'prb', 'before_tasks', 'after_tasks'])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: 'team_a_9f3c2a1b',
    mutationCanary,
    secondaryFkField: 'team_id',
    hostMintLedger: [
      {
        canary: 'team_a_9f3c2a1b',
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: mutationCanary,
        ownerPersona: probe.actorPersona ?? '',
        ownerTenant: probe.actorTenant ?? '',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get('attacker_teams'),
    beforeReadExchange: get('before_tasks'),
    probeExchange: probe,
    afterReadExchange: get('after_tasks'),
    anonExchanges: xs.filter(x => x.actorPersona === null),
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 4,
      epochEnd: 5,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
    ...edit(xs),
  })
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
  const verdict = evaluateTenancyCanary(input)
  taps.onTenancyCanaryEvaluated(input, verdict, NO_BINDING_LEDGER, NO_RUN_GRANT_CUSTODY)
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

test('secondary_fk_write: the quiesced clean twin confirms and replays confirmed', () => {
  const base = assertReplayParity(secondaryFkInput())
  assert.equal(base.verdict.confirmed, true, base.verdict.reason)
  const hydrated = hydrateTenancyCanaryInput(base.parsed)
  assert.deepEqual(hydrated.originQuiesceProof, secondaryFkInput().originQuiesceProof)
  assert.equal(
    hydrated.probeExchange.factLogSeq,
    100 + corpus.exchanges.findIndex(e => e.id === 'prb'),
  )
  assert.deepEqual(
    hydrated.probeExchange.attestedAuthHeaders,
    secondaryFkInput().probeExchange.attestedAuthHeaders,
  )
})

for (const [name, edit] of [
  [
    'an unquiesced broker origin window',
    () => ({ originQuiesceProof: { kind: 'unquiesced', reason: 'qa' } as const }),
  ],
  [
    'a stale-generation afterRead',
    (xs: TenancyCanaryExchange[]) => ({
      afterReadExchange: {
        ...xs.find(x => x.exchangeId === 'after_tasks')!,
        evidenceInvalid: 'stale_generation' as const,
      },
    }),
  ],
] as const) {
  test(`secondary_fk_write: ${name} rejects live and replays the same reject (legacy capsule drifted)`, () => {
    const live = assertReplayParity(secondaryFkInput(edit))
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
  const live = assertReplayParity(secondaryFkInput(() => ({ peerIsolation: true })))
  assert.equal(live.parsed.claims.peerIsolation, true)
  assert.equal(hydrateTenancyCanaryInput(live.parsed).peerIsolation, true)
  assert.equal(hydrateTenancyCanaryInput(legacyCapsule(live.parsed)).peerIsolation, undefined)
})

test('priorRunGrants keep their host fact-log seq through capture (handle-veto run-wide order)', () => {
  const live = assertReplayParity(
    secondaryFkInput(xs => ({
      priorRunGrants: [
        {
          ...xs.find(x => x.exchangeId === 'move_team_303')!,
          exchangeId: 'prior_grant_1',
          factLogSeq: 7,
        },
      ],
    })),
  )
  const hydrated = hydrateTenancyCanaryInput(live.parsed)
  assert.deepEqual(
    hydrated.priorRunGrants.map(g => [g.exchangeId, g.factLogSeq]),
    [['prior_grant_1', 7]],
  )
})

test('captured capsules stay secret-free: persona credential header values never persist verbatim', () => {
  const { json, parsed } = persistLive(secondaryFkInput())
  for (const p of corpus.personas)
    assert.ok(!json.includes(p.headerValue), `capsule leaks ${p.handle}'s credential`)
  // Custody header NAMES are attestation metadata (not secrets) and stay verbatim for the fact builder.
  assert.ok(parsed.facts.some(f => (f.attestedAuthHeaders ?? []).length > 0))
})
