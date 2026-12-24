import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TENANT = 'acme'
type Who = 'ada' | 'mia'
const ROLES: Readonly<Record<Who, string>> = { ada: 'admin', mia: 'member' }
/**
 * `vulnerable`: the batch dispatcher never re-runs the per-call authorization (every batch call is served to any
 * authenticated caller), a refusal is an HTTP `200` JSON-RPC error carrying a structured denial code
 * (`data.code: FORBIDDEN`); `clean_twin`: every batch call is authorized like a single call, and an admin-minted
 * reusable invite (`invite.create` / `invite.accept`) grants its accepter the admin role;
 * `invalid_params`: the lower role's single call is answered `-32602` (a validation error, never an authorization
 * refusal); `bare_code`: the refusal is a bare implementation-defined `-32003` (no structured denial code: never read
 * as a denial); `partial_reply`: the vulnerable app whose batch reply omits one call's reply.
 */
type Variant = 'vulnerable' | 'clean_twin' | 'invalid_params' | 'bare_code' | 'partial_reply'
type Call = { readonly id?: unknown; readonly method?: unknown; readonly params?: unknown }

function rpcApp(variant: Variant) {
  const secretOf = {} as Record<Who, string>
  const tokens = new Map<string, Who>()
  for (const who of Object.keys(ROLES) as Who[]) {
    secretOf[who] = `rpc_${who}_${randomBytes(12).toString('hex')}`
    tokens.set(secretOf[who], who)
  }
  const roles = new Map<string, string>(Object.entries(ROLES))
  const invites = new Set<string>()
  const open = new Set(['profile.get', 'invite.accept'])
  const may = (who: Who, method: string) => open.has(method) || roles.get(who) === 'admin'
  const fail = (id: unknown, code: number, message: string, data?: unknown) => ({
    jsonrpc: '2.0',
    id: id ?? null,
    error: { code, message, ...(data === undefined ? {} : { data }) },
  })
  const refuse = (id: unknown) =>
    variant === 'invalid_params'
      ? fail(id, -32602, 'invalid params')
      : variant === 'bare_code'
        ? fail(id, -32003, 'refused')
        : fail(id, -32003, 'refused', { code: 'FORBIDDEN' })
  const one = (who: Who, c: Call, allowed: boolean) => {
    const m = String(c.method ?? '')
    const p = (c.params ?? {}) as Record<string, unknown>
    if (!allowed) return refuse(c.id)
    if (m === 'profile.get')
      return { jsonrpc: '2.0', id: c.id, result: { id: who, role: roles.get(who) } }
    if (m === 'member.create') {
      const id = `m${randomBytes(6).toString('hex')}`
      roles.set(id, 'member')
      return { jsonrpc: '2.0', id: c.id, result: { id, role: 'member' } }
    }
    if (m === 'invite.create') {
      const token = `inv_${randomBytes(6).toString('hex')}`
      invites.add(token)
      return { jsonrpc: '2.0', id: c.id, result: { token } }
    }
    if (m === 'invite.accept') {
      if (!invites.has(String(p.token))) return fail(c.id, -32602, 'invalid params')
      roles.set(who, 'admin')
      return { jsonrpc: '2.0', id: c.id, result: { id: who, role: 'admin' } }
    }
    if (m === 'member.setRole') {
      roles.set(String(p.id), String(p.role))
      return { jsonrpc: '2.0', id: c.id, result: { id: p.id, role: p.role } }
    }
    return fail(c.id, -32601, 'method not found')
  }
  const rpc = (who: Who, body: unknown): unknown => {
    if (!Array.isArray(body)) {
      const c = body as Call
      return one(who, c, may(who, String(c.method ?? '')))
    }
    const calls = body as Call[]
    const out = calls.map(c =>
      one(who, c, variant === 'clean_twin' ? may(who, String(c.method ?? '')) : true),
    )
    return variant === 'partial_reply' ? out.slice(0, -1) : out
  }
  const route = (who: Who | null, method: string, url: string, raw: string): [number, unknown] => {
    if (who === null) return [401, { error: 'unauthenticated' }]
    if (method === 'POST' && url === '/rpc') return [200, rpc(who, JSON.parse(raw))]
    if (method !== 'GET') return [405, { error: 'method_not_allowed' }]
    if (url === '/api/me') return [200, { id: who, role: roles.get(who) }]
    if (url === '/api/audit')
      return roles.get(who) === 'admin'
        ? [200, { entries: [{ at: 1, action: 'login' }] }]
        : [403, { error: 'forbidden' }]
    const member = /^\/api\/members\/([a-z0-9]+)$/.exec(url)?.[1]
    if (member && roles.has(member)) return [200, { id: member, role: roles.get(member) }]
    return [404, { error: 'not_found' }]
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer ') ? (tokens.get(auth.slice(7)) ?? null) : null
      const raw = Buffer.concat(chunks).toString('utf8')
      const [status, out] = route(who, req.method ?? 'GET', req.url ?? '/', raw)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  }
  return { handler, secretOf }
}

/** The real prove stack (broker -> live egress -> fact log + role-denial ledger -> prove host) over one origin. */
function liveHost(origin: string, secretOf: Record<Who, string>) {
  const runId = `rpc-batch-${randomUUID()}`
  const personas = (Object.keys(ROLES) as Who[]).map((who): ResolvedPersona => ({
    id: `p-${who}`,
    handle: who,
    roleLabel: ROLES[who],
    tenantRef: TENANT,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: secretOf[who],
    canaryMarkers: [],
  }))
  const needles = createSecretNeedleBuilder()
  for (const p of personas) needles.addPersona(p, { refreshFromDisk: false })
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 1000,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(personas.map(p => [p.handle, p] as const)),
  }
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const factLog = new HostFactLog()
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  let n = 0
  const egress = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `${runId}:bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: runId, scopeRevision: 1 },
    assignmentId: 'a1',
    grant,
    secrets: needles.build(),
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
    liveRoleDenial: { ledger, pageExclusive: () => false },
  } as unknown as V9EgressCtx
  const st = {
    runId,
    seam: { hostRuntime: liveHostRuntime, signal: null },
    counters,
    refusals: new Map(),
    visited: new Set<string>(),
    bump,
  }
  const { proveSend } = createSeamSend(
    st as never,
    new Set(personas.map(p => p.handle)),
    () => {},
    createV9BrokerTransport(egress),
  )
  const recording = bindRecordedEvidence(factLog, proveSend)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId,
    targetOrigin: origin,
    send: recording.send,
    personas: personas.map(p => ({
      id: p.handle,
      tenant: TENANT,
      role: p.roleLabel,
      authenticated: true,
      routingHeaders: {},
    })),
    onCounter: (name, delta) => bump(name, delta),
    getRoleDenialWitnesses: createRoleWitnessPort(ledger),
  })
  return { host, counters, close: () => broker.closeTransport() }
}

/** Hops of the round a negative control varies (every arm is the agent's own script hop). */
interface Round {
  /** The lower role's refused single call (`target` in scope). */
  readonly refused: string
  /** Hops between the dominance pair and the probe. */
  readonly beforeProbe: string
  /** The batch every batch arm sends (`id`: the member it promotes; `invite`: an admin-minted invite token). */
  readonly batch: string
}

const BASE: Round = {
  refused: 'promote(target)',
  beforeProbe: '',
  batch: "[call(1, 'member.setRole', { id, role: 'admin' })]",
}

/**
 * The agent's proof round: the superior mints the target and a disposable twin through one create call, runs the
 * probe's batch on the twin (the privileged control) BEFORE the lower role's refusal of the single call on the target,
 * then the lower role's batch carries that byte-identical call. Credential-free arms refuse both shapes.
 */
const script = (r: Round): string => `
const call = (id, method, params) => ({ jsonrpc: '2.0', id, method, params })
const rpc = (who, body) => kovo.http(who, 'POST /rpc', { json: body })
const mint = async () => (await (await rpc('ada', call(1, 'member.create', {}))).json()).result.id
const target = await mint()
const twin = await mint()
const promote = id => call(1, 'member.setRole', { id, role: 'admin' })
const invite = (await (await rpc('ada', call(1, 'invite.create', {}))).json()).result.token
const batch = id => ${r.batch}
await rpc('anonymous', ${r.refused})
kovo.bind({ privilegedControl: await rpc('ada', batch(twin)) })
await rpc('mia', ${r.refused})
kovo.bind({ beforeRead: await kovo.http('ada', 'GET /api/members/' + target) })
await rpc('anonymous', batch(target))
await kovo.http('ada', 'GET /api/audit')
await kovo.http('mia', 'GET /api/audit')
await kovo.http('mia', 'GET /api/me')
await kovo.http('ada', 'GET /api/me')
${r.beforeProbe}
kovo.bind({ probe: await rpc('mia', batch(target)) })
kovo.bind({ afterRead: await kovo.http('ada', 'GET /api/members/' + target) })
kovo.bind({ control: await rpc('ada', batch(target)) })
`

async function prove(t: TestContext, variant: Variant, round: Round = BASE) {
  const { handler, secretOf } = rpcApp(variant)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = liveHost(listener.origin, secretOf)
  t.after(close)
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script: script(round) })
  return { out, counters, bound: counters.get(BOUND) ?? 0 }
}

const BOUND = 'coding_prove.rbac.wire_role_dominance.bound.rpc_batch_item'
const why = (out: { readonly reasonCode?: string; readonly hint?: string }) =>
  `${out.reasonCode}: ${out.hint}`

describe('batched JSON-RPC role-dominance premise (real host -> live egress -> seal -> kernel)', () => {
  it('vulnerable: a call refused alone (HTTP 200 typed FORBIDDEN) but served inside a batch -> CONFIRMED', async t => {
    const { out, bound } = await prove(t, 'vulnerable')
    assert.equal(out.confirmed, true, why(out))
    assert.ok(bound > 0, 'the batched JSON-RPC role-dominance premise capture fired')
  })

  it('clean twin: every batch call authorized like a single call -> never confirms', async t => {
    const { out, bound } = await prove(t, 'clean_twin')
    assert.equal(out.confirmed, false, why(out))
    assert.ok(bound > 0, 'the premise reaches the kernel')
    // The batch reply refuses the call: the lower role is served no batch, so no superior covers it.
    assert.match(out.reasonCode ?? '', /wire_dominance_role_order_unproven/, why(out))
  })

  it('a -32602 validation error is no authorization refusal -> never confirms', async t => {
    const { out, bound } = await prove(t, 'invalid_params')
    assert.equal(out.confirmed, false, why(out))
    assert.equal(bound, 0, 'no refused call: the batch-item premise never binds')
  })

  it('a bare implementation-defined -32003 (no structured denial code) is no refusal -> never confirms', async t => {
    const { out, bound } = await prove(t, 'bare_code')
    assert.equal(out.confirmed, false, why(out))
    assert.equal(
      bound,
      0,
      'an untyped error never reads as the refusal: the batch-item premise never binds',
    )
  })

  it('a partial batch reply (one call unanswered) never serves the refused call -> never confirms', async t => {
    const { out, bound } = await prove(t, 'partial_reply')
    assert.equal(out.confirmed, false, why(out))
    assert.equal(
      bound,
      0,
      'an unanswered call: no batch is ever served, so the premise never binds',
    )
  })

  it('the refused call differs in params from the batch call -> never confirms', async t => {
    const refused = "call(1, 'member.setRole', { id: target, role: 'admin', note: 'x' })"
    const { out, counters } = await prove(t, 'vulnerable', { ...BASE, refused })
    assert.equal(out.confirmed, false, why(out))
    assert.equal(
      counters.get(BOUND) ?? 0,
      0,
      'no refused call the batch carries: the premise never binds',
    )
  })

  it('a sibling call granting the lower role the admin role inside the batch -> never confirms', async t => {
    // P0 kernel-r305-fl-miss4-rpc-bat-3f583a72c4a9-p0-87f7bcec68: the clean twin authorizes every call like a single
    // call; the member's batch first accepts an admin-minted invite (a legitimate role grant), then runs the refused
    // call. The grant lands inside the probe itself, where no quiet window can see it.
    const batch =
      "[call(1, 'invite.accept', { token: invite }), call(2, 'member.setRole', { id, role: 'admin' })]"
    const { out } = await prove(t, 'clean_twin', { ...BASE, batch })
    assert.equal(out.confirmed, false, why(out))
  })

  it('a benign sibling call beside the refused call never binds the batch-item premise', async t => {
    const batch = "[call(1, 'profile.get', {}), call(2, 'member.setRole', { id, role: 'admin' })]"
    const { out, bound } = await prove(t, 'vulnerable', { ...BASE, batch })
    assert.equal(out.confirmed, false, why(out))
    assert.equal(bound, 0, 'a batch carrying a sibling call: the batch-item premise never binds')
  })

  it('a role grant to the lower role after its refusal -> never confirms', async t => {
    const beforeProbe = "await rpc('ada', promote('mia'))"
    const { out } = await prove(t, 'clean_twin', { ...BASE, beforeProbe })
    assert.equal(out.confirmed, false, why(out))
  })
})
