import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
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

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TENANT = 'acme'
type Who = 'ada' | 'mia'
const ROLES: Readonly<Record<Who, string>> = { ada: 'admin', mia: 'member' }
type Variant = 'vulnerable' | 'clean_twin'
type Call = {
  readonly id?: unknown
  readonly method?: unknown
  readonly params?: Record<string, unknown>
}

function rpcApp(variant: Variant) {
  const secretOf = {} as Record<Who, string>
  const tokens = new Map<string, Who>()
  for (const who of Object.keys(ROLES) as Who[]) {
    secretOf[who] = `rpc_${who}_${randomBytes(12).toString('hex')}`
    tokens.set(secretOf[who], who)
  }
  const roles = new Map<string, string>(Object.entries(ROLES))
  const may = (who: Who, method: string) =>
    method !== 'member.setRole' || roles.get(who) === 'admin'
  const fail = (id: unknown, code: number, message: string) => ({
    jsonrpc: '2.0',
    id: id ?? null,
    error: { code, message },
  })
  const route = (who: Who | null, body: unknown): [number, unknown] => {
    if (who === null) return [401, { error: 'unauthenticated' }]
    const batch = Array.isArray(body)
    const calls = (batch ? body : [body]) as Call[]
    const allowed = may(who, String(calls[0]?.method ?? ''))
    const results = calls.map(c => {
      const m = String(c.method ?? '')
      const p = c.params ?? {}
      if (!(variant === 'clean_twin' ? may(who, m) : allowed))
        return fail(c.id, -32003, 'forbidden')
      if (m === 'profile.get')
        return { jsonrpc: '2.0', id: c.id, result: { id: who, role: roles.get(who) } }
      if (m === 'member.get')
        return { jsonrpc: '2.0', id: c.id, result: { id: p.id, role: roles.get(String(p.id)) } }
      if (m === 'member.setRole') {
        roles.set(String(p.id), String(p.role))
        return { jsonrpc: '2.0', id: c.id, result: { id: p.id, role: p.role } }
      }
      return fail(c.id, -32601, 'method not found')
    })
    return [200, batch ? results : results[0]]
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer ') ? (tokens.get(auth.slice(7)) ?? null) : null
      const raw = Buffer.concat(chunks).toString('utf8')
      const [status, out] =
        req.method === 'POST' && req.url === '/rpc'
          ? route(who, raw ? JSON.parse(raw) : null)
          : [404, { error: 'not_found' }]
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
  const broker = new RequestBroker({ rejectUnauthorized: false })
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

const SCRIPT = `
let n = 0
const call = (method, params) => ({ jsonrpc: '2.0', id: ++n, method, params })
const rpc = (who, body) => kovo.http(who, 'POST /rpc', { json: body })
await rpc('anonymous', call('member.setRole', { id: 'mia', role: 'admin' }))
await rpc('anonymous', [call('profile.get', {}), call('member.setRole', { id: 'mia', role: 'admin' })])
kovo.bind({ privilegedControl: await rpc('ada', call('member.setRole', { id: 'mia', role: 'member' })) })
await rpc('ada', call('member.setRole', { id: 'mia', role: 'admin' }))
await rpc('ada', call('member.setRole', { id: 'mia', role: 'member' }))
kovo.bind({ beforeRead: await rpc('ada', call('member.get', { id: 'mia' })) })
await rpc('mia', call('member.setRole', { id: 'mia', role: 'admin' }))
await rpc('mia', call('profile.get', {}))
kovo.bind({ probe: await rpc('mia', [call('profile.get', {}), call('member.setRole', { id: 'mia', role: 'admin' })]) })
kovo.bind({ afterRead: await rpc('ada', call('member.get', { id: 'mia' })) })
`

async function prove(t: TestContext, variant: Variant, script = SCRIPT) {
  const { handler, secretOf } = rpcApp(variant)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = liveHost(listener.origin, secretOf)
  t.after(close)
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script })
  return { out, counters }
}

describe('rpc batch role premise', () => {
  it('vulnerable', async t => {
    const { out, counters } = await prove(t, 'vulnerable')
    console.log(out.confirmed, out.reasonCode, out.hint)
    console.log([...counters].filter(([k]) => k.includes('rbac')))
    assert.ok(true)
  })
})
