/**
 * PGT5-K6 pre-seeded anchor (<1s): a canary-less cross-tenant write against an entity the host seed created earlier in
 * the run (NO in-round `victimSetup`) anchors on the owner's tagged `beforeRead` and cites the host seed's own
 * prior-run create (`seededCreateOf`) on the untouched K6 `small_domain_transition` kernel. A served outsider flip the
 * anonymous caller and a third-tenant principal were denied confirms; every clean twin rejects or stays
 * `not_applicable` (0 FP): a refused probe, a served anonymous write, an entity filed into the actor's tenant, a seed
 * create by another persona, an unbound run log, an ambiguous seed, and a single pre-probe owner read.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleCanarylessCausalWrite } from '../src/server/verify/coding-prove/prove-canaryless-write-settlement.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

/** The declared tenancy write call whose armed anonymous-control gate the settlement's replay rides. */
const TENANCY_WRITE_CALL = { oracle: 'cross_tenant_write', mode: 'write' } as const

const ORIGIN = 'https://app.example.test'
const ITEM = '/api/items/it-1'
const BASE = { id: 'it-1', title: 'quarterly', archived: false }

const persona = (id: string, tenant: string | null): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: id === 'anonymous' ? null : 'member',
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
const PERSONAS = [
  persona('owner', 't-b'),
  persona('owner2', 't-b'),
  persona('viewer', 't-a'),
  persona('outsider', 't-c'),
  persona('anonymous', null),
]

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body?: unknown
  readonly response: unknown
  readonly role?: string
}

function exchange(s: Step, seq: number): RecordedProveExchange {
  const body = s.body === undefined ? undefined : JSON.stringify(s.body)
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    'x-csrf-token': 't-1',
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: s.body,
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(s.response),
    responseJson: s.response,
    actorPersona: s.who,
    actorTenant: PERSONAS.find(p => p.id === s.who)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
    ...(s.role === undefined ? {} : { roleTag: s.role }),
  }
}

interface Twin {
  readonly probeStatus?: number
  readonly anonStatus?: number
  /** The tenant the seeded entity names (default: the owner's `t-b`). */
  readonly entityTenant?: string
  /** The persona whose prior-run create minted the entity (default: the owner). */
  readonly seedWho?: string
  /** Prior-run seed creates of the entity (default 1). */
  readonly seeds?: number
  readonly runLog?: boolean
  readonly reRead?: boolean
}

/** Prior run: the host seed's create. Round: before, [check], probe, after, anon, outsider (no `victimSetup`). */
async function settle(t: Twin = {}) {
  const tenant_id = t.entityTenant ?? 't-b'
  const entity = (over: Record<string, unknown> = {}) => ({ ...BASE, tenant_id, ...over })
  const flip = { archived: true }
  const read = (id: string, over: Record<string, unknown> = {}, role?: string): Step => ({
    id,
    who: 'owner',
    method: 'GET',
    path: ITEM,
    status: 200,
    response: entity(over),
    ...(role === undefined ? {} : { role }),
  })
  const patch = (id: string, who: string, status: number, role?: string): Step => ({
    id,
    who,
    method: 'PATCH',
    path: ITEM,
    status,
    body: flip,
    response: status < 300 ? entity(flip) : { error: 'denied' },
    ...(role === undefined ? {} : { role }),
  })
  const seeds: Step[] = Array.from({ length: t.seeds ?? 1 }, (_, i) => ({
    id: `seed-create-${i}`,
    who: t.seedWho ?? 'owner',
    method: 'POST',
    path: '/api/items',
    status: 201,
    body: { title: 'quarterly' },
    response: entity(),
  }))
  const steps: Step[] = [
    read('before', {}, 'beforeRead'),
    // Gap 2A W0a: the CONTROL_FIRST host order (anon < peer control < owner re-read < probe).
    patch('anon', 'anonymous', t.anonStatus ?? 401, 'anon'),
    patch('outsider', 'outsider', 403, 'control'),
    ...(t.reRead === false ? [] : [read('check')]),
    patch('probe', 'viewer', t.probeStatus ?? 200, 'probe'),
    read('after', flip),
  ]
  const prior = seeds.map((s, i) => exchange(s, i + 1))
  // Gap 2A H1: the outsider's own served write (`session_capability` custody) closes the round.
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, prior.length + i + 1)),
    ['outsider'],
  )
  const log = new HostFactLog()
  for (const ex of [...prior, ...exchanges])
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
  const state = {
    exchanges,
    ...newRoundExecLedgers(),
    mints: new Map(),
    canaries: [],
  } as unknown as RoundState
  const captured: CausalProofRequest[] = []
  const core = {
    personaMap: new Map(PERSONAS.map(p => [p.id, p])),
    hostPersonaSessions: new Map(),
    evidence:
      t.runLog === false
        ? { kind: 'unbound', reason: 'test' }
        : { kind: 'recorded', factLog: log, recordedIds: new Set() },
    roleWitnesses: { kind: 'bound', witnesses: () => [], dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: (req: CausalProofRequest) => captured.push(req),
    },
    onCounter: () => undefined,
  } as unknown as ProveHostCore
  const probe = exchanges.find(e => e.exchangeId === 'probe')!
  const settled = await settleCanarylessCausalWrite(
    core,
    state,
    TENANCY_WRITE_CALL,
    probe,
    ITEM,
    'write',
  )
  return { settled, captured }
}

async function rejection(t: Twin): Promise<string> {
  const { settled } = await settle(t)
  assert.ok(settled.kind === 'settled', JSON.stringify(settled))
  assert.equal(settled.result.confirmed, false, JSON.stringify(settled.result))
  return `${settled.result.reasonCode}`
}

describe('PGT5-K6 pre-seeded anchor (settleCanarylessCausalWrite, no in-round victimSetup)', () => {
  test('TP: an outsider flip of a host-seeded entity confirms citing the seed create', async () => {
    const { settled, captured } = await settle()
    assert.ok(settled.kind === 'settled', JSON.stringify(settled))
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
    assert.equal(captured.length, 1)
    const request = captured[0]!
    assert.ok(request.family === 'small_domain_transition' && 'crossTenant' in request)
    assert.equal(request.effect.create, 'seed-create-0')
    assert.equal(request.effect.ownerBefore, 'before')
    assert.equal(request.effect.stability.kind, 're_read')
    assert.equal(request.crossTenant.entityTenant?.victimTenant.value, 't-b')
  })

  test('clean twin: a refused outsider write rejects', async () => {
    assert.equal(await rejection({ probeStatus: 403 }), 'causal_boundary_uncontrolled')
  })

  test('clean twin: a write anon may also make rejects', async () => {
    assert.equal(await rejection({ anonStatus: 200 }), 'causal_boundary_uncontrolled')
  })

  test('clean twin: an entity filed INTO the actor tenant rejects (entity tenant unattested)', async () => {
    assert.equal(await rejection({ entityTenant: 't-a' }), 'causal_boundary_uncontrolled')
  })

  test('clean twin: a seed created by another persona is no attested owner entity', async () => {
    assert.equal((await settle({ seedWho: 'owner2' })).settled.kind, 'not_applicable')
  })

  test('clean twin: no bound run log attests no seed create (not_applicable)', async () => {
    const { settled, captured } = await settle({ runLog: false })
    assert.equal(settled.kind, 'not_applicable')
    assert.equal(captured.length, 0)
  })

  test('clean twin: two seed creates minting the entity are ambiguous (unarmed)', async () => {
    const { settled } = await settle({ seeds: 2 })
    assert.ok(settled.kind === 'settled' && !settled.result.confirmed)
    assert.equal(settled.result.reasonCode, 'causal_write_unarmed')
    assert.match(settled.result.hint ?? '', /seed_create_ambiguous/)
  })

  test('clean twin: a single pre-probe owner read never credits (stability re-read missing)', async () => {
    const { settled } = await settle({ reRead: false })
    assert.ok(settled.kind === 'settled' && !settled.result.confirmed)
    assert.match(settled.result.hint ?? '', /stability_re_read_missing/)
  })
})
