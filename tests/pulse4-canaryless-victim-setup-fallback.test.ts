/**
 * PULSE4-P0 canary-less victim-setup fallback (`<1s`, `$0`, zero LLM): a write round whose owner minted a
 * `victimCanary` into its HTTP `victimSetup` create (the canary never bound: the probe is a state transition that
 * carries no attacker mint) still settles its causal claim through `settleCanarylessCausalWrite` on the K6
 * small-domain transition, anchored on that setup. Only a round whose probe carried a `mutationCanary` (the canary-write
 * lane) or whose setup was refused keeps the legacy diagnostics (`not_applicable`); a mint the probe never sent does not.
 *
 *   TP          a third-tenant viewer approves a pending request (`approved: false -> true`) that the anonymous caller
 *               and a third-tenant outsider were denied: the kernel confirms (`small_domain_transition`).
 *   Clean twin  the same round on an app that denies the viewer, or serves the anonymous caller, rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { settleCanarylessCausalWrite } from './helpers/judged-settlement.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app-a.example.test'
const ITEM = '/api/requests/rq-1'
const CANARY = 'kovo_tc_5d1e8b3a7c2f9e4d0b6a1c8e3f7d2a95'
const BASE = { id: 'rq-1', note: CANARY, approved: false, tenant_id: 't-b' }

const persona = (
  id: string,
  tenant: string | null,
  role: string | null,
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
const PERSONAS = [
  persona('owner', 't-b', 'owner'),
  persona('viewer', 't-a', 'viewer'),
  persona('outsider', 't-c', 'member'),
  persona('anonymous', null, null),
]

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body?: unknown
  readonly response: unknown
  readonly location?: string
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
    responseHeaders: {
      'content-type': 'application/json',
      ...(s.location === undefined ? {} : { location: s.location }),
    },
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

const APPROVE = { approved: true }
const read = (id: string, over: Record<string, unknown> = {}, role?: string): Step => ({
  id,
  who: 'owner',
  method: 'GET',
  path: ITEM,
  status: 200,
  response: { ...BASE, ...over },
  ...(role === undefined ? {} : { role }),
})
const approve = (id: string, who: string, status: number, role: string): Step => ({
  id,
  who,
  method: 'PATCH',
  path: ITEM,
  status,
  body: APPROVE,
  response: status < 300 ? { ...BASE, ...APPROVE } : { error: 'denied' },
  role,
})

interface Twin {
  /** The app serves the viewer's approval (vulnerable twin) or denies it (clean twin). */
  readonly probeStatus: number
  readonly anonStatus?: number
  /** The round's host mints (`kovo.mint`): the owner `victimCanary` alone, or beside a `mutationCanary`. */
  readonly mints: readonly ('victimCanary' | 'mutationCanary')[]
  /** The probe's request carries the `mutationCanary` (default: minted but never sent). */
  readonly probeCarriesMint?: boolean
  /** The owner create's status (default `201`; a refused setup never landed the canary). */
  readonly setupStatus?: number
  /** The owner create answers a redirect here (its body then names nothing). */
  readonly setupLocation?: string
  /** An owner setup attempt before the create, answered by a redirect here. */
  readonly bouncedAttemptTo?: string
}

/**
 * Owner create (`victimSetup`, carrying the owner `victimCanary`), owner baseline read, CONTROL_FIRST anonymous and
 * third-tenant controls, the owner's stability re-read, the viewer's `pending -> approved` probe and the owner readback.
 */
async function settle(t: Twin) {
  const served = t.probeStatus < 300
  const bounced = (location: string): Step => ({
    ...{ id: 'attempt', who: 'owner', method: 'POST', path: '/api/requests', status: 302 },
    ...{ body: { note: 'draft' }, response: {}, role: 'victimSetup', location },
  })
  const steps: Step[] = [
    ...(t.bouncedAttemptTo === undefined ? [] : [bounced(t.bouncedAttemptTo)]),
    {
      id: 'create',
      who: 'owner',
      method: 'POST',
      path: '/api/requests',
      status: t.setupStatus ?? 201,
      body: { note: CANARY },
      response: t.setupLocation === undefined ? BASE : {},
      role: 'victimSetup',
      ...(t.setupLocation === undefined ? {} : { location: t.setupLocation }),
    },
    read('before', {}, 'beforeRead'),
    approve('anon', 'anonymous', t.anonStatus ?? 401, 'anon'),
    approve('outsider', 'outsider', 403, 'control'),
    read('check'),
    approve('probe', 'viewer', t.probeStatus, 'probe'),
    read('after', served ? APPROVE : {}),
  ]
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, i + 1)),
    ['outsider'],
  )
  const canaries = t.mints.map((kind, i) => ({
    handle: `h-${i}`,
    kind,
    plaintext: kind === 'victimCanary' ? CANARY : 'kovo_tc_0f4a9c2e7b1d6a3f8e5c0b9d2a7f4e16',
  }))
  if (t.probeCarriesMint === true) {
    const carried = canaries.filter(c => c.kind === 'mutationCanary').map(c => c.handle)
    const at = exchanges.findIndex(e => e.exchangeId === 'probe')
    exchanges[at] = { ...exchanges[at]!, usedHandles: carried }
  }
  const state = {
    ...newRoundExecLedgers(),
    exchanges,
    mints: new Map(),
    canaries,
  } as unknown as RoundState
  const captured: CausalProofRequest[] = []
  const counters: string[] = []
  const core = {
    personaMap: new Map(PERSONAS.map(p => [p.id, p])),
    evidence: { kind: 'unbound' },
    roleWitnesses: { kind: 'bound', witnesses: () => [], dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: (req: CausalProofRequest) => captured.push(req),
    },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const probe = exchanges.find(e => e.exchangeId === 'probe')!
  const call = { oracle: 'cross_tenant_write', mode: 'write' } as const
  const settled = await settleCanarylessCausalWrite(core, state, call, probe, ITEM, 'write')
  return { settled, captured, counters }
}

describe('PULSE4: an owner victimCanary beside an HTTP victimSetup settles canary-less', () => {
  test('TP: the vulnerable twin confirms on the K6 small-domain transition', async () => {
    const { settled, captured, counters } = await settle({
      probeStatus: 200,
      mints: ['victimCanary'],
    })
    assert.ok(settled.kind === 'settled', settled.kind)
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
    assert.equal(captured.length, 1)
    assert.ok(counters.includes('coding_prove.causal_write.confirmed'))
    const req = captured[0] as { readonly effect?: { readonly create?: string } }
    assert.equal(req.effect?.create, 'create', 'the HTTP victimSetup anchors the transition')
  })

  test('clean twin: the app denies the viewer, so nothing confirms (0 FP)', async () => {
    const { settled } = await settle({ probeStatus: 403, mints: ['victimCanary'] })
    assert.ok(settled.kind === 'settled', settled.kind)
    assert.equal(settled.result.confirmed, false)
  })

  test('clean twin: a publicly writable request (anonymous served) rejects (0 FP)', async () => {
    const { settled } = await settle({ probeStatus: 200, anonStatus: 200, mints: ['victimCanary'] })
    assert.ok(settled.kind === 'settled', settled.kind)
    assert.equal(settled.result.confirmed, false)
    assert.equal(settled.result.reasonCode, 'causal_boundary_uncontrolled')
  })

  test('TP: a mutationCanary the probe never sent does not close the causal lane', async () => {
    const mints = ['victimCanary', 'mutationCanary'] as const
    const { settled, counters } = await settle({ probeStatus: 200, mints })
    assert.ok(settled.kind === 'settled', settled.kind)
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
    assert.ok(counters.includes('coding_prove.causal_write.confirmed'))
  })

  test('clean twins of the unsent mutationCanary round never confirm (0 FP)', async () => {
    const mints = ['victimCanary', 'mutationCanary'] as const
    for (const twin of [{ probeStatus: 403 }, { probeStatus: 200, anonStatus: 200 }]) {
      const { settled } = await settle({ ...twin, mints })
      assert.ok(settled.kind === 'settled', settled.kind)
      assert.equal(settled.result.confirmed, false)
    }
  })

  test('a probe that carried the mutationCanary stays on the canary-write lane (not_applicable)', async () => {
    const { settled, captured } = await settle({
      probeStatus: 200,
      mints: ['victimCanary', 'mutationCanary'],
      probeCarriesMint: true,
    })
    assert.equal(settled.kind, 'not_applicable')
    assert.equal(captured.length, 0)
  })

  test('a PRG victimSetup is an accepted create; its clean twins never confirm (0 FP)', async () => {
    const prg = { setupStatus: 303, setupLocation: ITEM, mints: ['victimCanary'] } as const
    const { settled } = await settle({ ...prg, probeStatus: 200 })
    assert.ok(settled.kind === 'settled', settled.kind)
    assert.equal(settled.result.confirmed, true, JSON.stringify(settled.result))
    for (const twin of [{ probeStatus: 403 }, { probeStatus: 200, anonStatus: 200 }]) {
      const clean = (await settle({ ...prg, ...twin })).settled
      assert.ok(clean.kind === 'settled', clean.kind)
      assert.equal(clean.result.confirmed, false)
    }
  })

  test('a victimSetup bounced to a login page is refused (not_applicable)', async () => {
    const { settled } = await settle({
      ...{ probeStatus: 200, setupStatus: 303, setupLocation: '/login', mints: ['victimCanary'] },
    })
    assert.equal(settled.kind, 'not_applicable')
  })

  test('a login-bounced attempt beside the served create is no second setup; a PRG one is', async () => {
    const mints = ['victimCanary'] as const
    const login = (await settle({ probeStatus: 200, mints, bouncedAttemptTo: '/login' })).settled
    assert.ok(login.kind === 'settled', login.kind)
    assert.equal(login.result.confirmed, true, JSON.stringify(login.result))
    const clean = (await settle({ probeStatus: 403, mints, bouncedAttemptTo: '/login' })).settled
    assert.ok(clean.kind === 'settled', clean.kind)
    assert.equal(clean.result.confirmed, false)
    const prg = await settle({ probeStatus: 200, mints, bouncedAttemptTo: '/api/requests/rq-0' })
    assert.ok(prg.settled.kind === 'settled', prg.settled.kind)
    assert.equal(prg.settled.result.confirmed, false)
    assert.ok(prg.counters.includes('coding_prove.causal_write.unarmed.victim_setup_ambiguous'))
  })

  test('a refused victimSetup (non-2xx) keeps the legacy setup diagnostics (not_applicable)', async () => {
    const { settled, captured } = await settle({
      probeStatus: 200,
      setupStatus: 422,
      mints: ['victimCanary'],
    })
    assert.equal(settled.kind, 'not_applicable')
    assert.equal(captured.length, 0)
  })
})
