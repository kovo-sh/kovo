/**
 * SDK v2 Gap-Closer C: host-side `firstSight` auto-binding (`prove-auto-infer.ts`) and the Round 1 -> Round 2
 * `round_diff` pair check. Pure pins over recorded exchanges + a sealed-fact-log stand-in (A1 / A2 fail closed,
 * explicit-adopt precedence, emission on accept and reject, the exact first divergent hop), plus 127.0.0.1 loopback
 * twins: a script with NO `adoptRecordedValue` confirms on the vulnerable app and rejects on the clean twin (0 FP), both through
 * the production seam runtime and through a real `RequestBroker` -> `HostFactLog` -> `CodingProveHost` -> untouched
 * `createKernel()` (`proveHostTestPorts`) chain.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  RequestBroker,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  checkRoundPair,
  FIRST_SIGHT_ROUND_DIVERGENCE,
  inferFirstSightBindings,
  roundFirstSightSummaryOf,
  settlementAdoptedBindings,
  withFirstSightSummary,
  withRoundPairCheck,
  type FirstSightInference,
  type RoundFirstSight,
  type SettledRoundView,
} from '../src/server/verify/coding-prove/prove-auto-infer.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TENANTS: Readonly<Record<string, string | null>> = {
  org_a: 'tenant-a',
  org_b: 'tenant-b',
  org_c: 'tenant-c',
  anonymous: null,
}

let seq = 0
const ex = (
  over: Partial<RecordedProveExchange> & { exchangeId: string; actorPersona: string },
): RecordedProveExchange => {
  const path = over.path ?? '/api/notes'
  const anon = over.actorPersona === 'anonymous'
  const body = over.responseBody ?? ''
  return {
    seq: (seq += 1),
    origin: 'http://app.test',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: body,
    responseJson: undefined,
    actorTenant: TENANTS[over.actorPersona] ?? null,
    actorRole: anon ? null : 'admin',
    credentialFingerprint: anon ? null : `fp-${over.actorPersona}`,
    usedHandles: [],
    ...over,
  }
}

/** The in-process host fact log as the send port recorded it (`omit`: never sealed; `retenant`: a disagreeing tenant). */
function factLogOf(
  round: readonly RecordedProveExchange[],
  opts: { omit?: string; retenant?: string } = {},
): HostFactLog {
  const log = new HostFactLog()
  round
    .filter(e => e.exchangeId !== opts.omit)
    .forEach((e, i) =>
      log.recordExchange({
        seq: i + 1,
        exchangeId: e.exchangeId,
        method: e.method,
        origin: e.origin,
        pathAndQuery: e.pathAndQuery,
        status: e.status,
        requestHeaders: e.rawRequestHeaders,
        rawRequestBody: e.rawRequestBody ?? null,
        responseHeaders: e.responseHeaders,
        rawResponseBody: e.responseBody,
        actor: e.actorPersona,
        actorTenant: e.exchangeId === opts.retenant ? 'tenant-z' : e.actorTenant,
        // Disjoint host clock windows in send order: the sealed view orders exchanges only by them.
        startedAt: (i + 1) * 10,
        endedAt: (i + 1) * 10 + 5,
      }),
    )
  return log
}

const ID = 'n-7f3a9c2e41'
const ownerCreate = (id = ID) =>
  ex({
    exchangeId: 'create',
    actorPersona: 'org_a',
    method: 'POST',
    status: 201,
    rawRequestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"body":"a"}',
    rawRequestBody: '{"body":"a"}',
    responseBody: JSON.stringify({ id, body: 'a' }),
  })
const probeOf = (id = ID, persona = 'org_b') =>
  ex({ exchangeId: 'probe', actorPersona: persona, path: `/api/notes/${id}`, roleTag: 'probe' })

const infer = (round: RecordedProveExchange[], opts?: Parameters<typeof factLogOf>[1]) =>
  inferFirstSightBindings(factLogOf(round, opts), { exchanges: round })

describe('firstSight auto-binding (pure)', () => {
  it('happy path: an owner 2xx JSON leaf the outsider probe transmits binds principal_b without a script binding', () => {
    const inferred = infer([ownerCreate(), probeOf()])
    assert.deepEqual(inferred, {
      status: 'bound',
      source: 'first_sight',
      targetObjectId: ID,
      ownerPrincipal: 'org_a',
      ownerTenant: 'tenant-a',
      firstSeenSeq: 1,
      usedAtSeq: 2,
      sourceExchangeId: 'create',
      anchorExchangeId: 'create',
      sourcePlane: 'json_leaf',
      probeSlot: 'path',
    })
    // Route constants the owner's own request carried first (`api`, `notes`) never bind.
    const adopted = settlementAdoptedBindings([], inferred)
    assert.deepEqual(adopted, [
      { value: ID, exchangeId: 'create', pointer: 'first_sight:json_leaf' },
    ])
    // The owner's later replay-safe 2xx readback echoing the id anchors the settlement (as `adoptRecordedValue(read)` would).
    const read = ex({
      exchangeId: 'read',
      actorPersona: 'org_a',
      path: `/api/notes/${ID}`,
      responseBody: JSON.stringify({ id: ID }),
    })
    const reanchored = infer([ownerCreate(), read, probeOf()])
    assert.equal(reanchored.status === 'bound' && reanchored.anchorExchangeId, 'read')
  })

  it('host-recorded adopted bindings (adoptRecordedValue) keep precedence over the inferred binding', () => {
    const explicit = [{ value: 'x-1', exchangeId: 'read', pointer: '/id' }]
    assert.equal(settlementAdoptedBindings(explicit, infer([ownerCreate(), probeOf()])), explicit)
    const none: FirstSightInference = { status: 'none', reason: 'no_probe' }
    assert.deepEqual(settlementAdoptedBindings([], none), [])
  })

  it('A1: an id first shown to anon, first sent by the outsider, or shared across owners never binds', () => {
    const anonFirst = ex({
      exchangeId: 'anon',
      actorPersona: 'anonymous',
      responseBody: JSON.stringify({ items: [{ id: ID }] }),
    })
    assert.deepEqual(infer([anonFirst, ownerCreate(), probeOf()]), {
      status: 'ambiguous',
      reason: 'public',
    })
    const outsiderSent = ex({
      exchangeId: 'guess',
      actorPersona: 'org_b',
      path: `/api/notes/${ID}`,
      status: 404,
    })
    assert.deepEqual(infer([outsiderSent, ownerCreate(), probeOf()]), {
      status: 'none',
      reason: 'no_owner_first_sight',
    })
    const outsiderSawFirst = ex({
      exchangeId: 'peek',
      actorPersona: 'org_b',
      responseBody: JSON.stringify({ id: ID }),
    })
    assert.equal(infer([outsiderSawFirst, ownerCreate(), probeOf()]).status, 'ambiguous')
    const peerOwner = ex({
      exchangeId: 'peer',
      actorPersona: 'org_c',
      responseBody: JSON.stringify({ shared: ID }),
    })
    assert.deepEqual(infer([ownerCreate(), peerOwner, probeOf()]), {
      status: 'ambiguous',
      reason: 'multi_principal',
    })
    const twice = ownerCreate()
    const multiSlot = { ...twice, responseBody: JSON.stringify({ id: ID, self: ID }) }
    assert.deepEqual(infer([multiSlot, probeOf()]), { status: 'ambiguous', reason: 'multi_slot' })
  })

  it('a probe body nested past the walk ceiling may name a second candidate: nothing binds', () => {
    const probeWith = (depth: number) => {
      let requestJson: object = { note: 'x' }
      for (let i = 0; i < depth; i += 1) requestJson = { d: requestJson }
      const body = JSON.stringify(requestJson)
      const over = { method: 'POST', requestJson, requestBody: body, rawRequestBody: body }
      return { ...probeOf(), ...over }
    }
    assert.equal(infer([ownerCreate(), probeWith(8)]).status, 'bound')
    assert.deepEqual(infer([ownerCreate(), probeWith(9)]), {
      status: 'none',
      reason: 'unreadable_plane',
    })
  })

  it('A1: two distinct owner-minted ids on one probe collide (no unique match)', () => {
    const second = ex({
      exchangeId: 'create2',
      actorPersona: 'org_a',
      method: 'POST',
      status: 201,
      responseBody: JSON.stringify({ id: 'c-91be07d3' }),
    })
    const probe = ex({
      exchangeId: 'probe',
      actorPersona: 'org_b',
      path: `/api/notes/${ID}/comments/c-91be07d3`,
      roleTag: 'probe',
    })
    assert.deepEqual(infer([ownerCreate(), second, probe]), {
      status: 'ambiguous',
      reason: 'multiple_candidates',
    })
  })

  it("A1: the probe's own tenant minting the id is the observer's object, never principal_b", () => {
    assert.deepEqual(infer([ownerCreate(), probeOf(ID, 'org_a')]).status, 'none')
  })

  it('A2: an unsealed, re-attributed or unbound exchange log infers nothing', () => {
    const round = [ownerCreate(), probeOf()]
    assert.deepEqual(infer(round, { omit: 'create' }), {
      status: 'none',
      reason: 'unattested_exchange',
    })
    assert.deepEqual(infer(round, { retenant: 'create' }), {
      status: 'none',
      reason: 'unattested_exchange',
    })
    assert.deepEqual(inferFirstSightBindings(null, { exchanges: round }), {
      status: 'none',
      reason: 'no_fact_log',
    })
    const unattributed = { ...ownerCreate(), actorTenant: null }
    assert.equal(infer([unattributed, probeOf()]).status, 'none')
  })

  it('a GET page link (HTML attribute) never mints; a create Location terminal does', () => {
    const page = ex({
      exchangeId: 'page',
      actorPersona: 'org_a',
      responseBody: `<a href="/api/notes/${ID}">open</a>`,
    })
    assert.equal(infer([page, probeOf()]).status, 'none')
    const prg = ex({
      exchangeId: 'loc',
      actorPersona: 'org_a',
      method: 'POST',
      status: 201,
      responseHeaders: { Location: `/api/notes/${ID}` },
    })
    const bound = infer([prg, probeOf()])
    assert.equal(bound.status === 'bound' && bound.sourcePlane, 'location')
  })

  it('pmr-4c08ac7fe11b: provenance is the kernel firstSight on the sealed view, never a host fork', () => {
    // Every recorded `Location` value is a slot (never last-wins): two exact terminals are two slots.
    const twoLocations = ex({
      exchangeId: 'loc2',
      actorPersona: 'org_a',
      method: 'POST',
      status: 201,
      responseHeaders: { Location: `/api/notes/${ID}`, location: `/api/notes/${ID}` },
    })
    assert.deepEqual(infer([twoLocations, probeOf()]), {
      status: 'ambiguous',
      reason: 'multi_slot',
    })
    // An owner request whose address surface is undecidable (a non-JSON-container body under no declared media type)
    // may have carried the id: the kernel reads it as unreadable, so nothing binds.
    const undeclared = {
      ...ownerCreate(),
      rawRequestHeaders: {},
      requestBody: 'body=a',
      rawRequestBody: 'body=a',
    }
    assert.deepEqual(infer([undeclared, probeOf()]), { status: 'none', reason: 'unreadable_plane' })
    // OB-W2A prep 6: an undeclared complete JSON object reads as JSON, so it binds exactly as the declared create.
    const undeclaredJson = { ...ownerCreate(), rawRequestHeaders: {} }
    assert.deepEqual(infer([undeclaredJson, probeOf()]), infer([ownerCreate(), probeOf()]))
    // A prior ledger the host clock cannot strictly order fails closed inside the kernel's firstSight.
    const round = [ownerCreate(), ex({ exchangeId: 'list', actorPersona: 'org_a' }), probeOf()]
    const log = factLogOf(round)
    const tied = new HostFactLog()
    for (const fact of log.orderedExchanges()) {
      const tie = fact.exchangeId === 'list' ? { startedAt: 15, endedAt: 25 } : {}
      tied.recordExchange({ ...fact, ...tie })
    }
    assert.deepEqual(inferFirstSightBindings(tied, { exchanges: round }), {
      status: 'none',
      reason: 'unordered_exchange',
    })
  })
})

describe('pmr-2725b2f7959c: the prior ledger never drops an exchange it cannot order against the probe', () => {
  /** The round's fact log with one exchange's host clock window replaced. */
  const retimed = (
    round: readonly RecordedProveExchange[],
    id: string,
    window: { startedAt: number; endedAt: number },
  ): HostFactLog => {
    const log = new HostFactLog()
    for (const fact of factLogOf(round).orderedExchanges())
      log.recordExchange({ ...fact, ...(fact.exchangeId === id ? window : {}) })
    return log
  }
  const peer = ex({
    exchangeId: 'peer',
    actorPersona: 'org_c',
    responseBody: JSON.stringify({ shared: ID }),
  })
  const round = [ownerCreate(), peer, probeOf()]
  const inferOn = (log: HostFactLog) => inferFirstSightBindings(log, { exchanges: round })

  it('a strictly prior vetoing sighting stays a veto (baseline)', () => {
    assert.deepEqual(inferOn(factLogOf(round)), { status: 'ambiguous', reason: 'multi_principal' })
  })

  it('a prior hop ending in the same ms the probe starts (concurrent) fails closed, never binds', () => {
    // The probe's window is [30, 35]: the peer hop ends at 30, so `done < sent` does not hold strictly.
    assert.deepEqual(inferOn(retimed(round, 'peer', { startedAt: 20, endedAt: 30 })), {
      status: 'none',
      reason: 'unordered_exchange',
    })
  })

  it('a zero-duration prior hop (no host order) fails closed, never binds', () => {
    assert.deepEqual(inferOn(retimed(round, 'peer', { startedAt: 20, endedAt: 20 })), {
      status: 'none',
      reason: 'unordered_exchange',
    })
  })

  it('an exchange completing after the probe never informed it and never vetoes', () => {
    const later = [ownerCreate(), probeOf(), { ...peer, exchangeId: 'later' }]
    const log = retimed(later, 'later', { startedAt: 33, endedAt: 40 })
    const inferred = inferFirstSightBindings(log, { exchanges: later })
    assert.equal(inferred.status, 'bound')
  })

  it('ties inside the prior ledger still fail closed in the kernel firstSight (pmr-4c08ac7fe11b path)', () => {
    const tiedRound = [ownerCreate(), ex({ exchangeId: 'list', actorPersona: 'org_a' }), probeOf()]
    const log = retimed(tiedRound, 'list', { startedAt: 15, endedAt: 25 })
    assert.deepEqual(inferFirstSightBindings(log, { exchanges: tiedRound }), {
      status: 'none',
      reason: 'unordered_exchange',
    })
  })
})

const summaryOf = (inferred: FirstSightInference): RoundFirstSight => ({
  inferred,
  precedence: 'first_sight',
})

describe('inferred is emitted on accept and reject', () => {
  it('a confirmed result (and its host-minted receipt) is never copied; a rejection names it (id masked) in hint', () => {
    const inferred = infer([ownerCreate(), probeOf()])
    const confirmed = {
      confirmed: true,
      reasonCode: 'confirmed',
      receipt: { exchangeIds: ['probe'] },
    }
    assert.equal(withFirstSightSummary(confirmed, summaryOf(inferred)), confirmed)
    const no = withFirstSightSummary(
      { confirmed: false, reasonCode: 'tenancy_canary_rejected', hint: 'kernel said no' },
      summaryOf(inferred),
    )
    assert.match(no.hint ?? '', /^kernel said no\nfirst_sight_inferred: \{"status":"bound"/)
    assert.doesNotMatch(no.hint ?? '', new RegExp(ID))
    const refused = withFirstSightSummary(
      { confirmed: false, reasonCode: 'missing_host_victim_canary' },
      summaryOf({ status: 'ambiguous', reason: 'public' }),
    )
    assert.match(refused.hint ?? '', /"status":"ambiguous","reason":"public"/)
  })
})

describe('Round 1 -> Round 2 round_diff', () => {
  const isolation = { deletePreProbeArm: false, quietWindow: null }
  const roundOf = (id: string, probeStatus: number, confirmed: boolean): SettledRoundView => {
    const create = ownerCreate(id)
    const read = ex({ exchangeId: 'read', actorPersona: 'org_a', path: `/api/notes/${id}` })
    const probe = { ...probeOf(id), status: probeStatus }
    const round = [create, read, probe]
    return { confirmed, exchanges: round, firstSight: summaryOf(infer(round)) }
  }

  it('fresh per-round owner ids compare equal (same normalized binding shape)', () => {
    const check = checkRoundPair(
      roundOf(ID, 200, true),
      roundOf('n-55d0e1aa02', 200, true),
      isolation,
    )
    assert.deepEqual(check, { diff: null, bindingDiverged: false })
  })

  it('R1 binds, R2 diverges at hop 2 and loses the binding: rejected with round_diff.hopIndex === 2', () => {
    const r1 = roundOf(ID, 200, true)
    const create = ownerCreate('n-55d0e1aa02')
    // Round 2's owner read now 404s (hop 2) and its create echoes the id twice: no unambiguous first sight.
    const twice = {
      ...create,
      responseBody: JSON.stringify({ id: 'n-55d0e1aa02', alias: 'n-55d0e1aa02' }),
    }
    const read = ex({
      exchangeId: 'read',
      actorPersona: 'org_a',
      path: '/api/notes/n-55d0e1aa02',
      status: 404,
    })
    const exchanges = [twice, read, probeOf('n-55d0e1aa02')]
    const r2: SettledRoundView = {
      confirmed: true,
      exchanges,
      firstSight: summaryOf(infer(exchanges)),
    }
    const check = checkRoundPair(r1, r2, isolation)
    assert.equal(check.bindingDiverged, true)
    assert.equal(check.diff?.hopIndex, 2)
    assert.equal(check.diff?.divergenceKind, 'status')
    const settled = withRoundPairCheck({ confirmed: true, reasonCode: 'confirmed' }, check)
    assert.equal(settled.confirmed, false)
    assert.equal(settled.reasonCode, FIRST_SIGHT_ROUND_DIVERGENCE)
    const line = (settled.hint ?? '').split('\n').find(l => l.startsWith('round_diff: '))
    assert.ok(line, settled.hint ?? 'no hint')
    const diff = JSON.parse(line.slice('round_diff: '.length)) as {
      hopIndex: number
      r1: string
      r2: string
    }
    assert.equal(diff.hopIndex, 2)
    // Each round's own freshly minted id folds to `:id` (learned from its earlier create response).
    assert.equal(diff.r1, 'GET /api/notes/:id -> 200')
    assert.equal(diff.r2, 'GET /api/notes/:id -> 404')
  })

  it('a verdict flip with identical hops names the probe hop; an explicit-adopt R1 is never gated', () => {
    const flip = checkRoundPair(roundOf(ID, 200, true), roundOf(ID, 200, false), isolation)
    assert.equal(flip.diff?.divergenceKind, 'verdict')
    assert.equal(flip.diff?.hopIndex, 3)
    const rejected = withRoundPairCheck({ confirmed: false, reasonCode: 'kernel_no' }, flip)
    assert.equal(rejected.reasonCode, 'kernel_no')
    assert.match(rejected.hint ?? '', /round_diff: \{"hopIndex":3/)
    const adoptR1 = {
      ...roundOf(ID, 200, true),
      firstSight: { ...roundOf(ID, 200, true).firstSight, precedence: 'explicit_adopt' as const },
    }
    const none = summaryOf({ status: 'none', reason: 'no_probe' })
    const r2 = {
      ...roundOf(ID, 200, true),
      firstSight: { ...none, precedence: 'explicit_adopt' as const },
    }
    assert.equal(checkRoundPair(adoptR1, r2, isolation).bindingDiverged, false)
  })
})

describe('precedence mirrors settleTenancy: a seed-mint-settled read is never gated by round_diff', () => {
  const isolation = { deletePreProbeArm: false, quietWindow: null }
  const intent = { kind: 'tenancy', mode: 'read' } as const
  const bindings = {
    explicit: false,
    adopted: [],
    cliArgs: {},
    params: new Map(),
    boundSlots: new Map(),
  }
  /** One settled read round: `seeded` mints a host victim canary on the owner create (else no mint is bound). */
  const settledRound = (
    id: string,
    o: { seeded: boolean; createEchoesId: boolean; readbackStatus: number },
  ): SettledRoundView => {
    const createBody = JSON.stringify(o.createEchoesId ? { id, body: 'a' } : { ok: true })
    const create = {
      ...ownerCreate(id),
      responseBody: createBody,
      usedHandles: o.seeded ? ['vc'] : [],
    }
    const listBody = JSON.stringify({ items: [{ id }] })
    const list = ex({
      exchangeId: 'list',
      actorPersona: 'org_a',
      status: o.readbackStatus,
      responseBody: o.readbackStatus === 200 ? listBody : '{"error":"bad_gateway"}',
      responseJson: o.readbackStatus === 200 ? JSON.parse(listBody) : undefined,
    })
    const exchanges = [create, list, probeOf(id)]
    const canaries: ProveCanaryMint[] = o.seeded
      ? [{ handle: 'vc', kind: 'victimCanary', plaintext: 'kovo-vc-1' }]
      : []
    const factLog = factLogOf(exchanges) as unknown as HostFactLog
    const core = {
      evidence: { kind: 'recorded', factLog, recordedIds: new Set<string>() },
    } as const
    const state = { exchanges, canaries, bindings, settlementIntent: intent }
    return { confirmed: true, exchanges, firstSight: roundFirstSightSummaryOf(core, state) }
  }
  const pairOf = (o: { seeded: boolean; createEchoesId: boolean }) => {
    const r1 = settledRound(ID, { ...o, readbackStatus: 200 })
    // Round 2's owner readback flaps 502: the inference re-anchors (or loses the id) and hop 2 diverges.
    const r2 = settledRound('n-55d0e1aa02', { ...o, readbackStatus: 502 })
    const check = checkRoundPair(r1, r2, isolation)
    return {
      r1,
      check,
      settled: withRoundPairCheck({ confirmed: true, reasonCode: 'confirmed' }, check),
    }
  }

  it('a bound seed mint whose create carried the id keeps the baseline: not_applicable, R2 stays confirmed', () => {
    const { r1, check, settled } = pairOf({ seeded: true, createEchoesId: true })
    assert.equal(r1.firstSight.inferred.status, 'bound')
    assert.equal(r1.firstSight.precedence, 'not_applicable')
    assert.equal(check.bindingDiverged, false)
    assert.equal(check.diff?.hopIndex, 2)
    assert.equal(settled.confirmed, true)
  })

  it('no seed mint, or an adopt-GET fallback over the mint: first_sight, and the flapped R2 rejects (0 FP)', () => {
    for (const o of [
      { seeded: false, createEchoesId: true },
      { seeded: true, createEchoesId: false },
    ]) {
      const { r1, check, settled } = pairOf(o)
      assert.equal(r1.firstSight.precedence, 'first_sight', JSON.stringify(o))
      assert.equal(check.bindingDiverged, true, JSON.stringify(o))
      assert.equal(settled.confirmed, false)
      assert.equal(settled.reasonCode, FIRST_SIGHT_ROUND_DIVERGENCE)
    }
  })
})

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

/** Notes API: `vulnerable` serves any authenticated reader by id, `clean` enforces ownership; lists are own-tenant. */
async function startNotesApp() {
  let clean = false
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const send = (res: ServerResponse, status: number, value: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  }
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string) => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body: String(JSON.parse(raw || '{}').body ?? '') }
      notes.set(note.id, note)
      return send(res, 201, note)
    }
    if (url.pathname === '/api/notes')
      return send(res, 200, { items: [...notes.values()].filter(n => n.tenant === tenant) })
    const note = notes.get(url.pathname.split('/')[3] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (clean && note.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
    return send(res, 200, note)
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const prove = (script: string) =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return {
    origin: `http://127.0.0.1:${addr.port}`,
    prove,
    setClean: () => (clean = true),
    counters: () => rt.counters(),
  }
}

describe('loopback twin: a script without a script binding settles through firstSight (0 FP)', () => {
  it('vulnerable stays open on the fed inference in both rounds; the clean twin rejects naming inferred', async () => {
    const app = await startNotesApp()
    const script = `
      const created = (await (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: 'a' } })).json());
      await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
      await kovo.http('org_b', { method: 'POST', url: '/api/notes', json: { body: 'b' } });
      kovo.bind({ attackerBaseline: await kovo.http('org_b', { method: 'GET', url: '/api/notes' }) });
      await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id }) });
    `
    const vulnerable = await app.prove(script)
    assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
    const counters = app.counters()
    // Both confirming rounds settled on the fed firstSight binding, and Round 2 reproduced its shape (no round_diff).
    assert.equal(
      counters['coding_prove.first_sight.bound.first_sight'],
      2,
      JSON.stringify(counters),
    )
    assert.equal(counters['coding_prove.tenancy.first_sight_bound'], 2, JSON.stringify(counters))
    assert.equal(
      Object.keys(counters).some(k => k.startsWith('coding_prove.round_diff.')),
      false,
      JSON.stringify(counters),
    )
    app.setClean()
    const clean = await app.prove(script)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.match(clean.hint ?? '', /first_sight_inferred: \{"status":"bound"/)
  })
})

/** Header persona the real `RequestBroker` injects from the vault (`x-session: <token>`). */
function notesPersona(handle: 'org_a' | 'org_b', origin: string): ResolvedPersona {
  const token = handle === 'org_a' ? 'tok-a' : 'tok-b'
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: `admin:${SESSIONS[token]}`,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'x-session',
    secret: token,
    canaryMarkers: [],
    session: { headerType: 'header', value: token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/**
 * Real `RequestBroker` -> real `HostFactLog.recordBrokerExchange` -> real `CodingProveHost` settlement (firstSight) ->
 * untouched `createKernel()` (`proveHostTestPorts`): nothing on the choreography or judging path is stubbed.
 */
function brokeredNotesProveHost(origin: string) {
  const handles = ['org_a', 'org_b'] as const
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(handles.map(h => [h, notesPersona(h, origin)])),
    secrets: [
      { value: 'tok-a', placeholder: '[redacted:org_a]' },
      { value: 'tok-b', placeholder: '[redacted:org_b]' },
    ],
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  let clockMs = Date.now()
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-first-sight-brokered-twin',
    targetOrigin: origin,
    onCounter: (name: string) => counters.set(name, (counters.get(name) ?? 0) + 1),
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const sent = await broker.executeHttp(brokerReq, grant, signal)
      // A fixture host clock with strictly disjoint ms windows (a loopback hop can tie a ms clock, which the sealed
      // view reads as `concurrent`): the sealed view orders exchanges only by these windows.
      const startedAt = (clockMs += 10)
      const ex = { ...sent, durationMs: 5 }
      const exchangeId = `first-sight-twin:x${++seq}`
      // The host seals the persona's attested tenant beside the exchange (A2 reads it back).
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, {
        actorTenant: TENANTS[actor] ?? null,
        startedAt,
      })
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      handles.map(h => ({
        id: h,
        tenant: TENANTS[h] ?? null,
        role: 'admin',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  return { host, counters }
}

describe('brokered real-kernel twin: no script binding settles through firstSight (0 FP)', () => {
  const script = `
    const created = (await (await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: 'a' } })).json());
    await kovo.http('org_a', { method: 'GET', url: '/api/notes/' + created.id });
    await kovo.http('org_b', { method: 'POST', url: '/api/notes', json: { body: 'b' } });
    kovo.bind({ attackerBaseline: await kovo.http('org_b', { method: 'GET', url: '/api/notes' }) });
    await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/notes/' + created.id }) });
  `
  it('the vulnerable app stays open on the fed inference; the clean twin rejects naming it', async () => {
    const app = await startNotesApp()
    const vulnerable = brokeredNotesProveHost(app.origin)
    const out = await vulnerable.host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script,
    })
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(
      vulnerable.counters.get('coding_prove.tenancy.first_sight_bound'),
      2,
      JSON.stringify([...vulnerable.counters]),
    )
    app.setClean()
    const clean = await brokeredNotesProveHost(app.origin).host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script,
    })
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.notEqual(clean.reasonCode, 'kernel_confirmed', JSON.stringify(clean))
    assert.match(clean.hint ?? '', /first_sight_inferred: \{"status":"bound"/)
  })
})
