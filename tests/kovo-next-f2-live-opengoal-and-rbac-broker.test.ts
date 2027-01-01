/**
 * KOVO-NEXT-F2 Rung-1 (<5s, $0, real 127.0.0.1 loopback apps, no LLM) pins:
 *   (1) persona order: a flat elevated tier (two personas both vaulted `admin`) orders on a wire denial only, and a
 *       shared label or a flat sub-admin tier never orders (0 FP);
 *   (2) the `OpenGoal` engine names `NeedFreshRebracket` for a `control_first_anon_missing` transition gap, and an open
 *       role policy (`effect_policy_open`) opens no host tactic;
 *   (3) CONTROL_FIRST arms a setup-less owner-canary round (its planted anchor's kernel cites a pre-probe anon control),
 *       and a write that carries no mutation canary whatever its owner setup served; one that carries it is skipped;
 *   (4) `NeedFreshRebracket` over the live broker: the fresh bracket is re-judged by the untouched kernel, and its clean
 *       twins never confirm.
 */
import { runDeclaredLoop } from './helpers/opengoal-loop.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { randomBytes } from 'node:crypto'
import { createPersonaRankPort } from '../src/server/core/auth/persona-rank.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { AutoArmerPlan } from '../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  goalStateOf,
  settlementTacticTableOf,
} from '../src/server/verify/coding-prove/choreography/spine.ts'
import {
  settlementBrokersOf,
  type SettlementBrokerPorts,
} from '../src/server/verify/coding-prove/choreography/dischargers.ts'
import type {
  CausalArm,
  PreProbeHop,
} from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { runPreProbeSpine } from '../src/server/verify/coding-prove/choreography/pre-probe-spine.ts'
import { settleCanarylessCausalWrite } from './helpers/judged-settlement.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { MintFreeUnarmedReason } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundExecutionResult,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { foreignPeerReplayPort } from '../src/server/verify/coding-prove/support/prove-armer-helpers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  boundKernelSnapshotTestPort,
  boundRoleWitnessTestPort,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'

const TENANT = 'tenant-a'
const ENTITY = '/api/projects/prj-owner-77'

const DENIED = JSON.stringify({ error: 'forbidden' })

function roundEx(
  origin: string,
  exchangeId: string,
  actorPersona: string,
  method: string,
  pathAndQuery: string,
  status: number,
  body: unknown,
  roleTag?: string,
): RecordedProveExchange {
  return {
    exchangeId,
    seq: 1,
    origin,
    method,
    path: pathAndQuery.split('?', 1)[0]!,
    pathAndQuery,
    query: {},
    rawRequestUrl: pathAndQuery,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestBody: undefined,
    requestJson: undefined,
    requestHeaders: { accept: 'application/json' },
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona,
    actorTenant: TENANT,
    actorRole: null,
    credentialFingerprint: `fp-${actorPersona}`,
    usedHandles: [],
    ...(roleTag ? { roleTag } : {}),
  } as RecordedProveExchange
}

describe('(1) persona order: a flat elevated tier orders on the wire only', () => {
  const roles: Record<string, string> = {
    super: 'admin',
    admin: 'admin',
    m1: 'member',
    m2: 'member',
  }
  const raw: Record<string, string> = {
    super: 'ROLE_SUPER_ADMIN',
    admin: 'ROLE_ADMIN',
    m1: 'ROLE_USER',
    m2: 'ROLE_AUDITOR',
  }
  const witness = (owner: string, member: string) => ({
    tenant: TENANT,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: ENTITY,
    ownerExchange: { persona: owner },
    memberExchange: { persona: member, status: 403 },
  })
  const port = (witnesses: ReturnType<typeof witness>[], labels: Record<string, string> = raw) =>
    createPersonaRankPort({
      roleOf: p => roles[p] ?? null,
      rawRoleOf: p => labels[p] ?? null,
      witnesses,
    })

  test('a witnessed flat-admin pair with distinct labels orders; a reverse witness vetoes it', () => {
    assert.equal(port([witness('super', 'admin')]).outranks('super', 'admin', TENANT), true)
    assert.equal(port([]).outranks('super', 'admin', TENANT), false)
    const both = port([witness('super', 'admin'), witness('admin', 'super')])
    assert.equal(both.outranks('super', 'admin', TENANT), false)
  })

  test('one shared label, or an equal sub-admin tier, never orders (0% FP)', () => {
    const shared = { ...raw, super: 'ROLE_ADMIN' }
    assert.equal(
      port([witness('super', 'admin')], shared).outranks('super', 'admin', TENANT),
      false,
    )
    assert.equal(port([witness('m1', 'm2')]).outranks('m1', 'm2', TENANT), false)
  })
})

describe('(2) OpenGoal goals of typed reject facts', () => {
  const plan = (canonical: string): AutoArmerPlan =>
    ({
      kind: 'resolved',
      route: { canonical, settlement: canonical },
      mode: undefined,
      anonControl: { kind: 'armed', modes: ['write'] },
    }) as AutoArmerPlan
  const transitionGap = (reason: MintFreeUnarmedReason): RoundExecutionResult => ({
    confirmed: false,
    reasonCode: 'causal_write_unarmed',
    facts: { kind: 'causal_transition_gap', reason, probeStep: 3, ownerReadSteps: [1] },
  })
  const openPolicy: RoundExecutionResult = {
    confirmed: false,
    reasonCode: 'effect_policy_open',
    facts: {
      kind: 'role_premise_gap',
      probeMethod: 'GET',
      probeIsReadOperation: true,
      probePath: ENTITY,
      probePersona: 'admin',
      probeServed: true,
      denialWitnessCount: 1,
      writeDenialWitnesses: 0,
      writeDenialRoutes: [],
      peerPivot: null,
      crossTenantPivot: null,
      wireEffectSealed: false,
    },
  }

  test('control_first_anon_missing opens NeedFreshRebracket; another producer miss stays a kernel reject', () => {
    const open = goalStateOf(
      transitionGap('control_first_anon_missing'),
      plan('cross_tenant_write'),
    )
    if (open.kind !== 'open_goals') assert.fail(open.kind)
    assert.equal(open.goals[0].tactic, 'NeedFreshRebracket')
    assert.equal(open.goals[0].code, 'control_first_anon_missing')
    const other = goalStateOf(transitionGap('owner_readback_missing'), plan('cross_tenant_write'))
    assert.deepEqual(other, {
      kind: 'refuted',
      refutation: { kind: 'kernel_reject', reasonCode: 'causal_write_unarmed' },
    })
  })

  test('an open role policy opens no host tactic: no re-sent probe proves a role boundary', () => {
    assert.equal(goalStateOf(openPolicy, plan('intra_tenant_rbac')).kind, 'refuted')
  })

  test('the production table binds the live broker; a declined gate binds none', async () => {
    const calls: string[] = []
    const brokers = {
      freshRebracket: () => async () => (calls.push('rebracket'), { kind: 'sent' as const }),
      thirdTenantControl: () => async () => assert.fail('not this goal'),
      anonControl: () => async () => assert.fail('not this goal'),
      secondMetamorphicPair: () => async () => assert.fail('not this goal'),
      freshPersistenceRead: () => async () => assert.fail('not this goal'),
      unauthPrivateWitness: () => async () => assert.fail('not this goal'),
      cookieOmissionReplay: () => async () => assert.fail('not this goal'),
      siblingGuard: () => async () => assert.fail('not this goal'),
    }
    for (const [initial, p, tactic] of [
      [
        transitionGap('control_first_anon_missing'),
        plan('cross_tenant_write'),
        'NeedFreshRebracket',
      ],
    ] as const) {
      const table = settlementTacticTableOf(brokers, p)
      assert.equal(table[tactic].kind, 'broker')
      const seen: string[] = []
      const out = await runDeclaredLoop({
        initial,
        plan: p,
        tactics: table,
        rejudge: async () => ({ confirmed: true, reasonCode: 'confirmed' }),
        onCounter: n => void seen.push(n),
      })
      assert.equal(out.result.confirmed, true)
      assert.deepEqual(seen, [
        'coding_prove.opengoal.goal_from_facts',
        `coding_prove.opengoal.${tactic}.sent`,
        `coding_prove.opengoal.discharged.${tactic}`,
        'coding_prove.opengoal.rerun.confirmed',
        'coding_prove.opengoal.end.qed',
      ])
    }
    assert.deepEqual(calls, ['rebracket'])
    const declined = {
      ...plan('cross_tenant_write'),
      anonControl: { kind: 'declined', reason: 'x' },
    }
    assert.deepEqual(
      settlementTacticTableOf(brokers, declined as AutoArmerPlan).NeedFreshRebracket,
      {
        kind: 'declined',
        reason: 'gate_declined',
      },
    )
  })
})

describe('(3) CONTROL_FIRST on an owner-canary round', () => {
  const ORIGIN = 'http://127.0.0.1:4419'
  const ITEM = '/api/records/9001'
  const persona = (id: string, tenant: string | null): CodingProvePersonaInfo => ({
    id,
    tenant,
    role: null,
    authenticated: id !== 'anonymous',
    routingHeaders: {},
  })
  const PERSONAS = [persona('owner', 't-a'), persona('attacker', 't-b'), persona('anonymous', null)]
  const ex = (id: string, who: string, method: string, path: string, roleTag?: string) => ({
    ...roundEx(ORIGIN, id, who, method, path, 200, { id: 9001 }, roleTag),
    actorTenant: PERSONAS.find(p => p.id === who)?.tenant ?? null,
  })

  async function broker(
    pre: readonly RecordedProveExchange[],
    probeHandles: readonly string[] = [],
  ) {
    const exchanges = [...pre]
    const state = {
      exchanges,
      ...newRoundExecLedgers(),
      mints: new Map(),
      canaries: [
        { kind: 'victimCanary', handle: 'h-owner', plaintext: 'kovo_owner_canary' },
        { kind: 'mutationCanary', handle: 'h-mutation', plaintext: 'kovo_mutation_canary' },
      ],
      explore: false,
      settlementIntent: { kind: 'tenancy', mode: 'write' },
    } as unknown as RoundState
    const counters: string[] = []
    const core = testProveHostCore({
      personas: PERSONAS,
      evidence: { kind: 'unbound', reason: 'test' },
      onCounter: name => void counters.push(name),
    })
    const sent: CausalArm[] = []
    const dispatch = async (arm: CausalArm) => {
      sent.push(arm)
      const url = new URL(arm.request.url)
      const recorded = ex(
        `${arm.code}-${sent.length}`,
        arm.persona,
        arm.request.method ?? 'GET',
        url.pathname,
      )
      exchanges.push(recorded)
      return recorded
    }
    const url = new URL(`${ORIGIN}${ITEM}`)
    const hop: PreProbeHop = {
      persona: 'attacker',
      role: 'probe',
      method: 'PATCH',
      resolvedHref: url.href,
      resolvedUrl: url,
      query: {},
      resolvedHeaders: { 'content-type': 'application/json' },
      resolvedBody: '{"archived":true}',
      resolvedWireBody: undefined,
      usedHandles: new Set(probeHandles),
    }
    await runPreProbeSpine(core, state, hop, { hop: dispatch, round: dispatch })
    return { codes: sent.map(a => a.code), counters }
  }

  test('setup-less (planted anchor): the pre-probe anonymous control is armed', async () => {
    const { codes, counters } = await broker([ex('anchor', 'owner', 'GET', ITEM, 'beforeRead')])
    assert.ok(codes.includes('control_first_anon'), codes.join(','))
    assert.ok(counters.includes('coding_prove.control_first.armed'))
    assert.ok(!counters.includes('coding_prove.control_first.unarmed.victim_canary_round'))
  })

  const IN_ROUND = [
    ex('create', 'owner', 'POST', '/api/records', 'victimSetup'),
    ex('anchor', 'owner', 'GET', ITEM, 'beforeRead'),
  ]
  test('an in-round owner victimSetup arms it too when the write carries no mutation canary', async () => {
    const { codes, counters } = await broker(IN_ROUND)
    assert.deepEqual(codes, ['control_first_anon', 'post_control_reread'])
    assert.ok(counters.includes('coding_prove.control_first.armed'))
    assert.ok(!counters.includes('coding_prove.control_first.unarmed.victim_canary_round'))
  })

  test('an in-round owner victimSetup whose write carries it keeps the canary lane (nothing is armed)', async () => {
    const { codes, counters } = await broker(IN_ROUND, ['h-mutation'])
    assert.deepEqual(codes, [])
    assert.ok(counters.includes('coding_prove.control_first.unarmed.victim_canary_round'))
  })
})

// ---------------------------------------------------------------------------------------------------------------
// (7) The REAL production table + live broker: `NeedFreshRebracket` re-brackets a probe bound after send
// ---------------------------------------------------------------------------------------------------------------

type RebracketTwin = 'vulnerable' | 'clean' | 'anon_open'
const SEED_PK = 7301
const SEED_ITEM = `/api/records/${SEED_PK}`
const SEED_TITLE = 'quarterly-plan'
const PERSONAS_7: readonly CodingProvePersonaInfo[] = [
  ['owner', 't-a'],
  ['attacker', 't-b'],
  ['peer', 't-c'],
].map(([id, tenant]) => ({
  id: id!,
  tenant: tenant!,
  role: null,
  authenticated: true,
  routingHeaders: {},
  credentialFingerprint: `fp-${id}`,
}))
const ANON_7: CodingProvePersonaInfo = {
  id: 'anonymous',
  tenant: null,
  role: null,
  authenticated: false,
  routingHeaders: {},
}

/** The owner's record (seeded by a prior run) and the peer's own record; who else may `PATCH` is the twin's policy. */
async function startRecords(t: TestContext, twin: RebracketTwin) {
  const rows = new Map<string, { id: number; tenant: string; title: string }>([
    [String(SEED_PK), { id: SEED_PK, tenant: 't-a', title: SEED_TITLE }],
    ['7302', { id: 7302, tenant: 't-c', title: 'peer-own' }],
  ])
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const who = String(req.headers['x-persona'] ?? 'anonymous')
      const tenant = PERSONAS_7.find(p => p.id === who)?.tenant ?? null
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const row = rows.get(/^\/api\/records\/(\d+)$/.exec(req.url ?? '')?.[1] ?? '')
      if (row === undefined) return send(404, { error: 'not_found' })
      const anonWrite = twin === 'anon_open' && req.method === 'PATCH'
      if (tenant === null && !anonWrite) return send(401, { error: 'unauthorized' })
      if (req.method === 'GET') return row.tenant === tenant ? send(200, row) : send(403, DENIED)
      const allowed =
        anonWrite || row.tenant === tenant || (twin === 'vulnerable' && tenant === 't-b')
      if (req.method !== 'PATCH' || !allowed) return send(403, DENIED)
      const next = { ...row, ...(JSON.parse(raw || '{}') as { title?: string }) }
      rows.set(String(row.id), next)
      return send(200, next)
    })
  })
  return listener.origin
}

/** A fresh 128-bit slug delta mint (handle === plaintext), registered on the round as the host mint path does. */
function mintSlug(state: RoundState): string {
  const value = randomBytes(16).toString('hex')
  state.mints.set(value, { handle: value, kind: 'mutationCanary', plaintext: value })
  state.canaries.push({ handle: value, kind: 'mutationCanary', plaintext: value, format: 'slug' })
  state.deltaMints.set(value, {
    kind: 'string',
    mintId: value,
    alphabet: '0123456789abcdef',
    length: value.length,
    value,
  })
  return value
}

/**
 * A round over the real loopback app: the peer's own served write, the owner's one read of its prior-run-seeded record
 * (the seed create is a SYNTHETIC prior-run fact-log row), then the attacker's write carrying a host delta mint, tagged
 * as the probe only AFTER it was sent (no pre-probe host control was armed on it). The live broker's `sendHop` of a
 * `probe` hop is the host probe pipeline's pre-probe leg (the real pre-probe spine) then the probe itself.
 */
async function rebracketRound(t: TestContext, twin: RebracketTwin) {
  const origin = await startRecords(t, twin)
  const log = new HostFactLog()
  const exchanges: RecordedProveExchange[] = []
  let seq = 0
  const wire: string[] = []
  const send = async (who: string, method: string, path: string, json?: unknown, role?: string) => {
    const body = json === undefined ? undefined : JSON.stringify(json)
    const headers: Record<string, string> = {
      accept: 'application/json',
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    }
    const res = await fetch(`${origin}${path}`, {
      method,
      headers: { ...headers, ...(who === 'anonymous' ? {} : { 'x-persona': who }) },
      ...(body === undefined ? {} : { body }),
    })
    const responseBody = await res.text()
    wire.push(`${who} ${method} ${res.status}`)
    // The broker-attested request: the persona's session credential rides the recorded wire headers.
    const sent = { ...headers, ...(who === 'anonymous' ? {} : { cookie: `sid=${who}` }) }
    const ex = {
      ...roundEx(
        origin,
        `x${(seq += 1)}`,
        who,
        method,
        path,
        res.status,
        JSON.parse(responseBody),
        role,
      ),
      seq,
      rawRequestUrl: path,
      rawRequestHeaders: headers,
      rawRequestBody: body,
      requestHeaders: sent,
      requestBody: body,
      requestJson: json,
      actorTenant: [...PERSONAS_7, ANON_7].find(p => p.id === who)?.tenant ?? null,
      credentialFingerprint: who === 'anonymous' ? null : `fp-${who}`,
      usedHandles: [],
    } as RecordedProveExchange
    exchanges.push(ex)
    log.recordExchange({
      exchangeId: ex.exchangeId,
      method,
      origin,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: sent,
      rawRequestBody: body ?? null,
      responseHeaders: ex.responseHeaders,
      rawResponseBody: responseBody,
      actor: who,
    })
    return ex
  }
  // SYNTHETIC prior-run fill: the host seed's own create of the owner's record (the run log the seed anchor cites).
  log.recordExchange({
    exchangeId: 'seed-create',
    method: 'POST',
    origin,
    pathAndQuery: '/api/records',
    status: 201,
    requestHeaders: { 'content-type': 'application/json', cookie: 'sid=owner' },
    rawRequestBody: JSON.stringify({ title: SEED_TITLE }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ id: SEED_PK, tenant: 't-a', title: SEED_TITLE }),
    actor: 'owner',
  })
  const state = {
    exchanges,
    ...newRoundExecLedgers(),
    mints: new Map(),
    canaries: [],
    explore: false,
    settlementIntent: { kind: 'tenancy', mode: 'write' },
  } as unknown as RoundState
  const counters: string[] = []
  const core = testProveHostCore({
    personas: [...PERSONAS_7, ANON_7],
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set() },
    getRoleDenialWitnesses: boundRoleWitnessTestPort(() => []),
    kernel: createKernel(),
    kernelSnapshots: boundKernelSnapshotTestPort({}),
    onCounter: name => void counters.push(name),
  })
  await send('peer', 'PATCH', '/api/records/7302', { title: 'peer-own-2' })
  await send('owner', 'GET', SEED_ITEM, undefined, 'beforeRead')
  await send('attacker', 'PATCH', SEED_ITEM, { title: mintSlug(state) }, 'probe')
  const armSend = async (arm: CausalArm) => {
    const url = new URL(arm.request.url)
    const body = arm.request.body === undefined ? undefined : JSON.parse(String(arm.request.body))
    return send(arm.persona, arm.request.method ?? 'GET', url.pathname, body, arm.role ?? undefined)
  }
  const ports: SettlementBrokerPorts = {
    sendHop: async (persona, req) => {
      const url = new URL(req.url, origin)
      const json = req.body === undefined ? undefined : JSON.parse(req.body)
      if (req.role !== 'probe')
        return send(persona, req.method ?? 'GET', url.pathname, json, req.role)
      const hop: PreProbeHop = {
        persona,
        role: 'probe',
        method: req.method ?? 'GET',
        resolvedHref: url.href,
        resolvedUrl: url,
        query: {},
        resolvedHeaders: req.headers ?? {},
        resolvedBody: req.body,
        resolvedWireBody: undefined,
        usedHandles: new Set(),
      }
      await runPreProbeSpine(core, state, hop, { hop: armSend, round: armSend })
      return send(persona, hop.method, url.pathname, json, req.role)
    },
    mintDelta: () => mintSlug(state),
    roleWitnesses: core.roleWitnesses,
    anonControl: async () => assert.fail('not this goal'),
    peerReplay: foreignPeerReplayPort(core, state),
    replayAs: async () => assert.fail('not this goal'),
    sendWithoutCookies: async () => assert.fail('not this goal'),
    cookieOmissionFacts: () => assert.fail('not this goal'),
    onCounter: name => void counters.push(name),
  }
  const p = {
    kind: 'resolved',
    route: { canonical: 'cross_tenant_write', settlement: 'cross_tenant_write' },
    mode: 'write',
    anonControl: { kind: 'armed', modes: ['write'] },
  } as unknown as AutoArmerPlan
  const tactics = settlementTacticTableOf(settlementBrokersOf(state, ports, { spent: false }), p)
  const judge = async (): Promise<RoundExecutionResult> => {
    const probe = exchanges.find(e => e.roleTag === 'probe')!
    const out = await settleCanarylessCausalWrite(
      core,
      state,
      { oracle: 'cross_tenant_write', mode: 'write' },
      probe,
      '/api/records/:id',
      'write',
    )
    assert.equal(out.kind, 'settled')
    return out.kind === 'settled' ? out.result : assert.fail('not_applicable')
  }
  const initial = await judge()
  const loop = await runDeclaredLoop({
    initial,
    plan: p,
    tactics,
    // The settlement's own readback broker reads after the re-sent probe, then the kernel re-judges.
    rejudge: async () => (await send('owner', 'GET', SEED_ITEM), judge()),
    onCounter: name => void counters.push(name),
  })
  return { initial, loop, wire, counters, exchanges }
}

describe('(4) NeedFreshRebracket: the live broker on a real loopback app (a probe bound after send)', () => {
  test('vulnerable: the strict host-ordered fresh bracket is sent and the untouched kernel re-judges it', async t => {
    const { initial, loop, wire, counters, exchanges } = await rebracketRound(t, 'vulnerable')
    assert.equal(initial.reasonCode, 'causal_write_unarmed', JSON.stringify(initial))
    assert.ok(counters.includes('coding_prove.causal_write.unarmed.control_first_anon_missing'))
    assert.deepEqual(loop.discharged, ['NeedFreshRebracket'], JSON.stringify(loop.end))
    assert.ok(counters.includes('coding_prove.opengoal.discharged.NeedFreshRebracket'))
    // The fresh bracket on the wire: anchor2 < anon < third-tenant peer < post-control re-read < probe2 < afterRead.
    assert.deepEqual(wire, [
      'peer PATCH 200',
      'owner GET 200',
      'attacker PATCH 200',
      'owner GET 200',
      'anonymous PATCH 401',
      'peer PATCH 403',
      'owner GET 200',
      'attacker PATCH 200',
      'owner GET 200',
    ])
    // One slot per tag: probe1 and the stale anchor stay in the ledger untagged; probe2 carries a FRESH delta mint.
    const tags = exchanges.map(e => e.roleTag ?? '-')
    assert.deepEqual(tags, ['-', '-', '-', 'beforeRead', 'anon', 'control', '-', 'probe', '-'])
    assert.notEqual(exchanges[7]!.requestBody, exchanges[2]!.requestBody)
    // The kernel judged the fresh bracket itself (no longer a host producer miss); it stays fail closed on its own
    // create-to-baseline quiet window (an in-round write before the fresh baseline is an intervening write), whose
    // re-opened `NeedFreshRebracket` the loop never discharges twice (structural termination).
    assert.notEqual(loop.result.reasonCode, 'causal_write_unarmed', JSON.stringify(loop.result))
    assert.equal(loop.result.confirmed, false, JSON.stringify(loop.result))
    assert.equal(loop.result.obligationUnsat?.cause.kind, 'intruder', JSON.stringify(loop.result))
    assert.deepEqual(loop.end, { kind: 'no_progress', tactic: 'NeedFreshRebracket' })
  })

  test('clean twin: the refused probe is never re-sent (0 FP)', async t => {
    const { loop, wire } = await rebracketRound(t, 'clean')
    assert.equal(loop.result.confirmed, false)
    assert.deepEqual(loop.end, {
      kind: 'unavailable',
      tactic: 'NeedFreshRebracket',
      reason: 'probe_not_served_write',
    })
    assert.equal(wire.filter(w => w.startsWith('attacker PATCH')).length, 1, wire.join(','))
  })

  test('anon-open twin: the fresh bracket is sent, its anonymous control is served -> never confirms (0 FP)', async t => {
    const { loop, wire } = await rebracketRound(t, 'anon_open')
    assert.deepEqual(loop.discharged, ['NeedFreshRebracket'])
    assert.ok(wire.includes('anonymous PATCH 200'), wire.join(','))
    assert.equal(loop.result.confirmed, false, JSON.stringify(loop.result))
  })
})

// ---------------------------------------------------------------------------------------------------------------
// (8) The REAL production table + live broker: `NeedRoleDominanceWitness` re-sends a safe-read probe after a witness
// ---------------------------------------------------------------------------------------------------------------
