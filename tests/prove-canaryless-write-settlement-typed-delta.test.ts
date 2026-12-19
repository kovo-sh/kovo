/**
 * Canary-less typed-delta settlement (<1s, pmr-e69edaed6482): a `tenancy_canary` write round that minted only a host
 * delta mint (no victim canary) reaches `settleCanarylessCausalWrite`, whose typed-delta arm confirms ALONE. That arm
 * must bind the entity's own tenant: an entity body naming no tenant is `causal_write_unarmed`
 * (`entity_tenant_unbound`), never a confirmation on principal tenancy alone; a bound victim tenant still confirms,
 * and an owner entry filed into the actor's tenant is vetoed by the kernel.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import { createKernel } from '../src/server/kernel/index.ts'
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
const NOTE = '/api/notes/n-41'
const MINT = '3f9a1c7e5b2d8046af1e9c3b7d5a2e8f60'
const DELTA: HostDeltaMint = {
  kind: 'string',
  mintId: 'h-mint',
  alphabet: '0123456789abcdef',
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
const PERSONAS = [
  persona('owner', 't-a'),
  persona('attacker', 't-b'),
  persona('peer', 't-c'),
  persona('anonymous', null),
]
const TAGS: Readonly<Record<string, string>> = {
  create: 'victimSetup',
  baseline: 'beforeRead',
  anon: 'anon',
  peer: 'control',
  probe: 'probe',
}

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly status: number
  readonly body?: Record<string, unknown>
  readonly response: Record<string, unknown>
}

function exchange(s: Step, seq: number): RecordedProveExchange {
  const body = s.body === undefined ? undefined : JSON.stringify(s.body)
  const path = s.method === 'POST' ? '/api/notes' : NOTE
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  const ex: RecordedProveExchange = {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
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
  }
  return TAGS[s.id] === undefined ? ex : { ...ex, roleTag: TAGS[s.id] }
}

/** The entity fields every owner-visible body carries (`{}`: the body names no tenant). */
async function settle(entity: Record<string, unknown>) {
  const write = (id: string, who: string, status: number): Step => ({
    id,
    who,
    method: 'PATCH',
    status,
    body: { code: MINT },
    response: status === 200 ? { id: 'n-41', code: MINT } : { error: 'denied' },
  })
  const steps: Step[] = [
    {
      id: 'create',
      who: 'owner',
      method: 'POST',
      status: 201,
      body: { code: '0' },
      response: { id: 'n-41', code: '0', ...entity },
    },
    {
      id: 'baseline',
      who: 'owner',
      method: 'GET',
      status: 200,
      response: { id: 'n-41', code: '0', ...entity },
    },
    // Gap 2A Blocker 2: this standalone claim cites only CONTROL_FIRST controls, then the owner's post-control re-read.
    write('anon', 'anonymous', 401),
    write('peer', 'peer', 403),
    {
      id: 're-read',
      who: 'owner',
      method: 'GET',
      status: 200,
      response: { id: 'n-41', code: '0', ...entity },
    },
    write('probe', 'attacker', 200),
    {
      id: 'readback',
      who: 'owner',
      method: 'GET',
      status: 200,
      response: { id: 'n-41', code: MINT, ...entity },
    },
  ]
  // Gap 2A H1: the third-tenant peer's own served write (`session_capability` custody) closes the round.
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, i + 1)),
    ['peer'],
  )
  const state = {
    exchanges,
    ...newRoundExecLedgers(),
    mints: new Map(),
    canaries: [],
  } as unknown as RoundState
  state.deltaMints.set(DELTA.mintId, DELTA)
  const counters: string[] = []
  const core = {
    personaMap: new Map(PERSONAS.map(p => [p.id, p])),
    evidence: { kind: 'unbound' },
    kernel: createKernel(),
    kernelSnapshots: { kind: 'bound', onCausalProofEvaluated: () => undefined },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const probe = exchanges.find(e => e.exchangeId === 'probe')!
  const settled = await settleCanarylessCausalWrite(
    core,
    state,
    TENANCY_WRITE_CALL,
    probe,
    NOTE,
    'write',
  )
  return { settled, counters }
}

describe('canary-less typed-delta write settlement requires the entity tenant', () => {
  test('clean twin: an entity body naming no tenant never confirms alone (entity_tenant_unbound)', async () => {
    const { settled, counters } = await settle({})
    assert.ok(settled.kind === 'settled', JSON.stringify(settled))
    assert.equal(settled.result.confirmed, false, JSON.stringify(settled.result))
    assert.equal(settled.result.reasonCode, 'causal_write_unarmed')
    assert.match(settled.result.hint ?? '', /entity_tenant_unbound/)
    assert.ok(!counters.includes('coding_prove.causal_write.confirmed'))
  })

  test('clean twin: an owner entry filed into the actor tenant is vetoed', async () => {
    const { settled } = await settle({ tenant: 't-a', workspace: 't-b' })
    assert.ok(settled.kind === 'settled')
    assert.equal(settled.result.confirmed, false, JSON.stringify(settled.result))
  })

  test('TP: an entity bound to the victim tenant confirms through the causal kernel', async () => {
    const { settled } = await settle({ tenant: 't-a' })
    assert.ok(settled.kind === 'settled')
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
  })
})
