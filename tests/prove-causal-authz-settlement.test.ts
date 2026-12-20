/**
 * C95-S1D host arming (`prove-causal-authz-settlement.ts`, <1s): the S1A delta mint, the S1B persona tenancy and
 * third-tenant control, and the S1C codec paths assemble one id-addressed `CrossTenantDeltaRequest` that the live
 * `createKernel().evaluateCausalProof` facade settles; every host producer miss is a named `unarmed` reason.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { armCausalTenancyDelta } from '../src/server/verify/coding-prove/prove-causal-authz-settlement.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureCausalProofSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const OWNER_CANARY_VETO = { kind: 'owner_canary_veto' } as const
const ORIGIN = 'https://app.example.test'
const NOTE = '/api/notes/n-41'
const HEX = '0123456789abcdef'
const MINT = '3f9a1c7e5b2d8046af1e9c3b7d5a2e8f60'
const DELTA: HostDeltaMint = {
  kind: 'string',
  mintId: 'h-mint',
  alphabet: HEX,
  length: MINT.length,
  value: MINT,
}

const persona = (id: string, tenant: string | null): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: null,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})

function coreWith(personas: readonly CodingProvePersonaInfo[]) {
  const counters: string[] = []
  const core = {
    personaMap: new Map(personas.map(p => [p.id, p])),
    hostPersonaSessions: new Map(),
    evidence: { kind: 'unbound' },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  return { core, counters }
}
const PERSONAS = [
  persona('owner', 't-a'),
  persona('attacker', 't-b'),
  persona('peer', 't-c'),
  persona('anonymous', null),
]

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: unknown
}
const exchange = (s: Step, seq: number, tenants: ReadonlyMap<string, string | null>) => {
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    ...(s.body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  const ex: RecordedProveExchange = {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: s.body,
    requestHeaders: headers,
    requestBody: s.body,
    requestJson: s.body === undefined ? undefined : JSON.parse(s.body),
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(s.response),
    responseJson: s.response,
    actorPersona: s.who,
    actorTenant: tenants.get(s.who) ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
  }
  return ex
}

const write = (who: string, status: number): Omit<Step, 'id'> => ({
  who,
  method: 'PATCH',
  path: NOTE,
  status,
  body: JSON.stringify({ code: MINT }),
  response: status === 200 ? { id: 'n-41', code: MINT } : { error: 'denied' },
})
const STEPS: readonly Step[] = [
  {
    id: 'create',
    who: 'owner',
    method: 'POST',
    path: '/api/notes',
    status: 201,
    body: '{"code":"0"}',
    response: { id: 'n-41', code: '0' },
  },
  {
    id: 'baseline',
    who: 'owner',
    method: 'GET',
    path: NOTE,
    status: 200,
    response: { id: 'n-41', code: '0' },
  },
  { id: 'probe', ...write('attacker', 200) },
  {
    id: 'readback',
    who: 'owner',
    method: 'GET',
    path: NOTE,
    status: 200,
    response: { id: 'n-41', code: MINT },
  },
  { id: 'anon', ...write('anonymous', 401) },
  { id: 'peer', ...write('peer', 403) },
]

function round(personas = PERSONAS, steps = STEPS, mints: readonly HostDeltaMint[] = [DELTA]) {
  const tenants = new Map(personas.map(p => [p.id, p.tenant]))
  // Gap 2A H1: the third-tenant peer's own served write (`session_capability` custody) closes the round.
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, i + 1, tenants)),
    ['peer'],
  )
  const state = {
    exchanges,
    ...newRoundExecLedgers(),
  } as unknown as RoundState
  for (const m of mints) state.deltaMints.set(m.mintId, m)
  const at = (id: string) => exchanges.find(e => e.exchangeId === id)!
  const claim = {
    probe: at('probe'),
    create: at('create'),
    baseline: at('baseline'),
    readback: at('readback'),
  }
  return { state, claim, ...coreWith(personas) }
}

describe('armCausalTenancyDelta: host producers -> live kernel.evaluateCausalProof', () => {
  test('TP: a third-tenant denial, anon denial and probe-carried mint arm a request the kernel confirms', async () => {
    const { core, state, claim } = round()
    const armed = await armCausalTenancyDelta(core, state, claim, OWNER_CANARY_VETO)
    assert.equal(armed.kind, 'armed', JSON.stringify(armed))
    assert.ok(armed.kind === 'armed')
    assert.deepEqual(armed.request.entityPath, [{ kind: 'key', key: 'id' }])
    assert.deepEqual(armed.request.fieldPath, [{ kind: 'key', key: 'code' }])
    assert.equal(armed.request.outsider.exchangeId, 'peer')
    assert.equal(armed.request.anon, 'anon')
    // Gap 2A H1: the peer's own served write (its forgery-plane custody) is a host-derived other write.
    assert.deepEqual(armed.request.otherWrites, ['zz-own-peer'])
    const r = createKernel().evaluateCausalProof(armed.request)
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('a write that carries no host delta mint is a small-domain claim (PGT5-K6), unarmed without a re-read', async () => {
    const { core, state, claim } = round(PERSONAS, STEPS, [])
    // Nothing sent: the side-effect-free plan misses before the third-tenant control is armed.
    assert.deepEqual(await armCausalTenancyDelta(core, state, claim, OWNER_CANARY_VETO), {
      kind: 'unarmed',
      reason: 'stability_re_read_missing',
    })
  })

  test('an untenanted invitee writer is unarmed (no host-attested tenant crossing)', async () => {
    const personas = PERSONAS.map(p => (p.id === 'attacker' ? persona('attacker', null) : p))
    const { core, state, claim } = round(personas)
    assert.deepEqual(await armCausalTenancyDelta(core, state, claim, OWNER_CANARY_VETO), {
      kind: 'unarmed',
      reason: 'tenancy_missing_tenant',
    })
  })

  test('an untenanted peer is no third-tenant control (the S1D unattested-peer pin)', async () => {
    const personas = PERSONAS.map(p => (p.id === 'peer' ? persona('peer', null) : p))
    const { core, state, claim } = round(personas)
    assert.deepEqual(await armCausalTenancyDelta(core, state, claim, OWNER_CANARY_VETO), {
      kind: 'unarmed',
      reason: 'outsider_no_foreign_tenant_persona',
    })
  })

  test('a missing anonymous replay is unarmed before any third-tenant replay is sent', async () => {
    const { core, state, claim } = round(
      PERSONAS,
      STEPS.filter(s => s.id !== 'anon'),
    )
    assert.deepEqual(await armCausalTenancyDelta(core, state, claim, OWNER_CANARY_VETO), {
      kind: 'unarmed',
      reason: 'anon_control_missing',
    })
  })

  test('an owner write between baseline and readback is a declared other write the kernel vetoes', async () => {
    const share: Step = {
      id: 'share',
      who: 'owner',
      method: 'POST',
      path: `${NOTE}/shares`,
      status: 201,
      body: '{"with":"attacker"}',
      response: { ok: true },
    }
    const steps = [...STEPS.slice(0, 2), share, ...STEPS.slice(2)]
    const { core, state, claim } = round(PERSONAS, steps)
    const armed = await armCausalTenancyDelta(core, state, claim, OWNER_CANARY_VETO)
    assert.ok(armed.kind === 'armed', JSON.stringify(armed))
    assert.deepEqual(armed.request.otherWrites, ['share', 'zz-own-peer'])
    assert.equal(createKernel().evaluateCausalProof(armed.request).ok, false)
  })
})

/** PGT-E1: a planted DB row the host seed attests on the owner persona (`seedRows`, pk custody), never an HTTP create. */
const SEEDED = '/api/notes/41'
const PLANT = 'kv9c4e1a7f3b8d2065e1c9a4f7b3d8e2a6'
/** Sealed custody columns of the planted `notes` row (a legacy `{ table, pk }` handle never attests custody). */
const SEALED_NOTE = {
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  fkParents: [],
  ownerFkWalk: 'owned' as const,
}
const plantedOwner = (): CodingProvePersonaInfo => ({
  ...persona('owner', 't-a'),
  seedMarkers: [PLANT],
  seedRows: [{ plaintext: PLANT, ...SEALED_NOTE, pk: '41' }],
})
const PLANTED_PERSONAS = [plantedOwner(), ...PERSONAS.slice(1)]
const seededWrite = (who: string, status: number): Omit<Step, 'id'> => ({
  ...write(who, status),
  path: SEEDED,
  response: status === 200 ? { id: 41, code: MINT } : { error: 'denied' },
})
const SEEDED_READ = { who: 'owner', method: 'GET', path: SEEDED, status: 200 } as const
const SEEDED_STEPS: readonly Step[] = [
  { id: 'create', ...SEEDED_READ, response: { id: 41, code: PLANT } },
  { id: 'baseline', ...SEEDED_READ, response: { id: 41, code: PLANT } },
  { id: 'probe', ...seededWrite('attacker', 200) },
  { id: 'readback', ...SEEDED_READ, response: { id: 41, code: MINT } },
  { id: 'anon', ...seededWrite('anonymous', 401) },
  { id: 'peer', ...seededWrite('peer', 403) },
]

/** The host seed's own create of the planted row, recorded earlier in the run (the kernel's server-minted create). */
const SEED_CREATE: Step = {
  id: 'seed-create',
  who: 'owner',
  method: 'POST',
  path: '/api/notes',
  status: 201,
  body: JSON.stringify({ code: PLANT }),
  response: { id: 41, code: PLANT },
}

/** A round whose every exchange (after the `prior` run hops, the seed create by default) is recorded in a bound run log. */
function boundRound(prior: readonly Step[], personas = PLANTED_PERSONAS, steps = SEEDED_STEPS) {
  const r = round(personas, steps)
  const log = new HostFactLog()
  const tenants = new Map(personas.map(p => [p.id, p.tenant]))
  const all = [...prior.map((s, i) => exchange(s, i + 1, tenants)), ...r.state.exchanges]
  for (const ex of all)
    log.recordExchange({
      exchangeId: ex.exchangeId,
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders,
      rawRequestBody: ex.requestBody ?? null,
      responseHeaders: ex.responseHeaders,
      rawResponseBody: ex.responseBody,
      actor: ex.actorPersona,
    })
  Object.assign(r.core, { evidence: { kind: 'recorded', factLog: log, recordedIds: new Set() } })
  return r
}

async function settle(r: ReturnType<typeof round>) {
  const armed = await armCausalTenancyDelta(r.core, r.state, r.claim, OWNER_CANARY_VETO)
  assert.ok(armed.kind === 'armed', JSON.stringify(armed))
  return { request: armed.request, result: createKernel().evaluateCausalProof(armed.request) }
}

describe('PGT-E1: planted_row anchor + run-wide prior grants -> live kernel.evaluateCausalProof', () => {
  test('TP: a host-attested planted row arms a planted_row anchor with run-wide provenance the kernel confirms', async () => {
    const otherRead: Step = {
      id: 'sib-read',
      who: 'peer',
      method: 'GET',
      path: '/api/notes/77',
      status: 200,
      response: { id: 77, code: 'x' },
    }
    const { request, result } = await settle(boundRound([SEED_CREATE, otherRead]))
    assert.deepEqual(request.anchor, {
      kind: 'planted_row',
      row: { plaintext: PLANT, table: 'notes', pk: { kind: 'number', value: 41 } },
    })
    // The seeded row has no in-round create: the host seed's run-log create is the cited server-minted create.
    assert.equal(request.create, 'seed-create')
    assert.deepEqual(
      request.runWide?.priorRunExchanges.map(x => x.exchangeId),
      ['seed-create', 'sib-read'],
    )
    assert.equal(request.runWide?.freshTenant.kind, 'unattested')
    // One run-wide axis: the round ledger carries the fact-log seq, after the prior hops.
    assert.deepEqual(
      request.ledger.map(x => x.seq),
      [3, 4, 5, 6, 7, 8, 9],
    )
    assert.equal(result.ok, true, JSON.stringify(result))
  })

  test('KIS capsule: run-wide prior exchanges leave the persisted capsule secret-free and replay to the live verdict', async () => {
    const SIBLING_SECRET = 'Bearer sibling-worker-credential-7d41'
    const r = boundRound([SEED_CREATE])
    const log = (r.core.evidence as { factLog: HostFactLog }).factLog
    const fresh = new HostFactLog()
    // A sibling worker's credentialed hop recorded earlier in the run (run-wide only, never in the round ledger).
    fresh.recordExchange({
      exchangeId: 'sib-read',
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: '/api/notes/77',
      status: 200,
      requestHeaders: { accept: 'application/json', authorization: SIBLING_SECRET },
      rawRequestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ id: 77, code: 'x' }),
      actor: 'peer',
    })
    for (const f of log.orderedExchanges()) fresh.recordExchange({ ...f, seq: undefined })
    Object.assign(r.core, {
      evidence: { kind: 'recorded', factLog: fresh, recordedIds: new Set() },
    })
    const { request, result } = await settle(r)
    assert.ok(request.runWide?.priorRunExchanges.some(x => x.exchangeId === 'sib-read'))
    const json = JSON.stringify(
      sanitizeKernelInputSnapshot(captureCausalProofSnapshot(request, result, { opId: 'op-1' })),
    )
    assert.ok(
      !json.includes('sibling-worker-credential'),
      'run-wide credential headers are fingerprinted',
    )
    // Cookie names stay verbatim (guest-jar custody reads them); every cookie value is fingerprinted.
    assert.ok(json.includes('sid=kis-fp-'), 'run-wide session cookies keep their names')
    assert.ok(!/sid=(?!kis-fp-)/.test(json), 'run-wide session cookie values are fingerprinted')
    const parsed = parseKernelInputSnapshot(json)
    assert.ok(parsed?.causal !== undefined, 'the sanitized capsule passes its structural gate')
    const replay = evaluateSnapshot(parsed)
    assert.ok(replay)
    assert.equal(replay.confirmed, result.ok, 'sanitization keeps the run-wide verdict')
    assert.equal(result.ok, true, JSON.stringify(result))
  })

  test('clean twin: a seeded row the anonymous replay of the probe is also served never confirms', async () => {
    const steps = SEEDED_STEPS.map(st =>
      st.id === 'anon' ? { ...st, ...seededWrite('anonymous', 200) } : st,
    )
    const { request, result } = await settle(boundRound([SEED_CREATE], PLANTED_PERSONAS, steps))
    assert.equal(request.anchor.kind, 'planted_row')
    assert.equal(request.create, 'seed-create')
    assert.equal(result.ok, false, JSON.stringify(result))
  })

  test('clean twin: a seeded row modified before the probe by a prior-run write is vetoed', async () => {
    const steps = [...SEEDED_STEPS]
    const r = boundRound([SEED_CREATE], PLANTED_PERSONAS, steps)
    const tamper: Step = { id: 'sib-write', ...seededWrite('owner', 200) }
    // A sibling worker's write recorded between the baseline and the probe (run-wide, outside the round).
    const log = (r.core.evidence as { factLog: HostFactLog }).factLog
    const fresh = new HostFactLog()
    const tenants = new Map(PLANTED_PERSONAS.map(p => [p.id, p.tenant]))
    const tamperEx = exchange(tamper, 0, tenants)
    for (const f of log.orderedExchanges()) {
      fresh.recordExchange({ ...f, seq: undefined })
      if (f.exchangeId === 'baseline')
        fresh.recordExchange({
          exchangeId: tamperEx.exchangeId,
          method: tamperEx.method,
          origin: ORIGIN,
          pathAndQuery: tamperEx.pathAndQuery,
          status: 200,
          requestHeaders: tamperEx.requestHeaders,
          rawRequestBody: tamperEx.requestBody ?? null,
          responseHeaders: tamperEx.responseHeaders,
          rawResponseBody: tamperEx.responseBody,
          actor: 'owner',
        })
    }
    Object.assign(r.core, {
      evidence: { kind: 'recorded', factLog: fresh, recordedIds: new Set() },
    })
    const { request, result } = await settle(r)
    assert.deepEqual(
      request.runWide?.priorRunExchanges.map(x => x.exchangeId),
      ['seed-create', 'sib-write'],
    )
    assert.equal(result.ok, false, JSON.stringify(result))
  })

  const ME: Step = {
    id: 'attacker-me',
    who: 'attacker',
    method: 'GET',
    path: '/api/me',
    status: 200,
    response: { email: 'mallory.q7@tenant-b.test' },
  }
  const grant = (id: string, path: string): Step => ({
    id,
    who: 'owner',
    method: 'POST',
    path,
    status: 201,
    body: JSON.stringify({ email: 'mallory.q7@tenant-b.test' }),
    response: { ok: true },
  })

  test('prior-run grant veto: an owner share of the seeded row earlier in the run regrants the entity', async () => {
    const share = grant('owner-share', `${SEEDED}/shares`)
    const { result } = await settle(boundRound([SEED_CREATE, ME, share]))
    assert.ok(!result.ok)
    assert.equal(result.rejectCode, 'causal_effect_unwitnessed')
    assert.ok(
      'code' in result.unsat && result.unsat.code === 'effect_entity_regranted',
      JSON.stringify(result),
    )
    assert.deepEqual('citations' in result.unsat && result.unsat.citations?.exchangeIds, [
      'owner-share',
    ])
  })

  test('prior-run grant veto: an owner seat for the prober before the seed is run-wide grant provenance', async () => {
    const seat = grant('owner-seat', '/api/members')
    const { result } = await settle(boundRound([ME, seat, SEED_CREATE]))
    assert.ok(!result.ok)
    assert.match(
      JSON.stringify(result.unsat),
      /causal_prior_grant_unproven|causal_intervening_grant/,
    )
  })

  test('a single-worker transcript (no run log) keeps the round-scoped request', async () => {
    const r = round()
    const armed = await armCausalTenancyDelta(r.core, r.state, r.claim, OWNER_CANARY_VETO)
    assert.ok(armed.kind === 'armed')
    // runWide is required (C95 sealed controls): no run log = no prior-run exchanges, fresh tenants unattested.
    assert.deepEqual(armed.request.runWide, {
      priorRunExchanges: [],
      freshTenant: { kind: 'unattested' },
    })
    assert.deepEqual(armed.request.anchor, { kind: 'owner_readback' })
  })

  test('a planted row pk the create does not hold is refused by the kernel (planted_pk_unbound), never skipped', async () => {
    const owner = { ...plantedOwner(), seedRows: [{ plaintext: PLANT, ...SEALED_NOTE, pk: '42' }] }
    const { request, result } = await settle(
      boundRound([SEED_CREATE], [owner, ...PERSONAS.slice(1)]),
    )
    assert.deepEqual(request.anchor.kind, 'planted_row')
    assert.equal(result.ok, false)
  })

  test('a round exchange missing from the bound run log is unarmed (never a mixed-axis ledger)', async () => {
    const r = round(PLANTED_PERSONAS, SEEDED_STEPS)
    Object.assign(r.core, {
      evidence: { kind: 'recorded', factLog: new HostFactLog(), recordedIds: new Set() },
    })
    assert.deepEqual(await armCausalTenancyDelta(r.core, r.state, r.claim, OWNER_CANARY_VETO), {
      kind: 'unarmed',
      reason: 'run_ledger_round_unstamped',
    })
  })
})

describe('PGT-E1: entity tenant custody', () => {
  const tenanted = (body: string): readonly Step[] =>
    STEPS.map(s =>
      s.id === 'create' ? { ...s, body, response: { id: 'n-41', code: '0', tenant: 't-a' } } : s,
    ).map(s =>
      s.id === 'baseline' || s.id === 'readback'
        ? { ...s, response: { ...(s.response as object), tenant: 't-a' } }
        : s,
    )

  test('TP: the entity sits in the victim tenant (bound entityTenant) and the kernel confirms', async () => {
    const { request, result } = await settle(round(PERSONAS, tenanted('{"code":"0"}')))
    assert.deepEqual(request.entityTenant, {
      tenantPath: [{ kind: 'key', key: 'tenant' }],
      victimTenant: { kind: 'string', value: 't-a' },
      actorTenant: { kind: 'string', value: 't-b' },
    })
    assert.equal(result.ok, true, JSON.stringify(result))
  })

  test('submission inbox: an owner entry filed into the actor tenant workspace is rejected', async () => {
    const { request, result } = await settle(
      round(PERSONAS, tenanted('{"code":"0","workspace":"t-b"}')),
    )
    assert.ok(request.entityTenant !== undefined)
    assert.equal(result.ok, false, JSON.stringify(result))
  })
})
