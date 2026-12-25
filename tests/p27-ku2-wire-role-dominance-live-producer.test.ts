/**
 * P27-KU2 Rung 1 (<5s, `$0`, real 127.0.0.1 loopback app, no LLM, no internal mocks): the live producer of the KU-2
 * `wire_role_dominance` premise end to end through the REAL `CodingProveHost` -> `createSeamSend` -> `RequestBroker`
 * persona injection -> live egress (`createV9BrokerTransport`: `HostFactLog` + `LiveRoleDenialLedger` feed) -> the
 * RBAC settlement's causal-arm broker (`completeRbacCausalArms` -> `resolveRoundWireRoleDominance`, sealing with the
 * kernel's `sealWireDominanceTranscript`) -> the untouched kernel.
 *
 * Synthetic `app-a` invoices API, three same-tenant personas with opaque role tokens: `founder` mints the invoices,
 * `steward` holds the decorator-guarded read (`GET /api/v1/invoices/:id`), `curator` is the probe's actor. Every round
 * is the agent's own script (no host-declared premise): a disposable twin invoice the steward deletes (the privileged
 * control), the target invoice, the steward's before-read, credential-free controls, the separating pair, the actor
 * alive read (mirrored by the steward), the probe, the after-read and the steward's byte-identical mirror of the probe.
 *   - vulnerable: `DELETE /api/v1/invoices/:id` lacks its role decorator -> CONFIRMED via `same_object` (both rounds);
 *   - four clean twins reject at 0 FP with the kernel's typed codes: the only separating evidence a superior write
 *     (`wire_dominance_role_order_unproven`), a same-rank verb-level split (`wire_dominance_non_monotonic_effect`), a
 *     team object's denial cited for a team-less one (`wire_dominance_object_mismatch`) and a per-object grant inside
 *     the window (`wire_dominance_window_mutated`);
 *   - `same_singleton_write`: the producer binds the singleton scope on a settings write, and the claim still fails
 *     closed: global dominance needs the superior's byte-identical mirror of the probe, so its host marker is never the
 *     probe's alone (`readback_marker_provenance_tainted`; the R3-05 negative control's verdict, end to end).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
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
import {
  bounceTo,
  HTML,
  LOGIN_GATE,
  PUBLIC_PAGE_WITH_DIALOG,
} from './helpers/followed-login-bounce-wire.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const TENANT = 'tenant-a'
type Who = 'founder' | 'steward' | 'curator'
const ROLES: Readonly<Record<Who, string>> = {
  founder: 'founder',
  steward: 'steward',
  curator: 'curator',
}
type Json = Record<string, unknown>

/**
 * The twin app. `vulnerable`: the invoice read is steward-only, its DELETE carries no role decorator. Each clean twin
 * authorizes the curator's probe by design and differs in the evidence that separates the two personas.
 */
type AppMode =
  | 'vulnerable'
  | 'superior_write_only'
  | 'verb_level'
  | 'team_object'
  | 'object_grant'
  | 'singleton'
  | 'login_gate'
  | 'login_dialog'

interface Invoice {
  title: string
  total: number
  status: string
  team: boolean
  approver: string | null
  deleted: boolean
}

function app(mode: AppMode) {
  const tokens = new Map<string, Who>()
  const secretOf = {} as Record<Who, string>
  for (const who of Object.keys(ROLES) as Who[]) {
    secretOf[who] = `ku2_${who}_${randomBytes(12).toString('hex')}`
    tokens.set(secretOf[who], who)
  }
  const invoices = new Map<string, Invoice>()
  const settings = { plan: 'team', seats: 4, deleted: false }
  const view = (i: Invoice): Json => ({ title: i.title, total: i.total, status: i.status })
  const route = (
    who: Who | null,
    method: string,
    path: string,
    body: Json | null,
  ): [number, Json] => {
    if (who === null) return [401, { error: 'unauthenticated' }]
    if (method === 'GET' && path === '/api/v1/profile') return [200, { plan: 'team', seats: 4 }]
    if (method === 'GET' && path === '/api/v1/ledger')
      return who === 'steward'
        ? [200, { entries: 12, balance: 900 }]
        : [403, { error: 'forbidden' }]
    if (path === '/api/v1/settings/billing') {
      if (method === 'GET')
        return who === 'curator'
          ? [403, { error: 'forbidden' }]
          : [200, { plan: settings.plan, seats: settings.seats }]
      if (method === 'PATCH') {
        settings.plan = String(body?.plan ?? settings.plan)
        return [200, { plan: settings.plan, seats: settings.seats }]
      }
    }
    if (method === 'POST' && path === '/api/v1/invoices') {
      if (who === 'curator') return [403, { error: 'forbidden' }]
      const id = `inv_${randomBytes(5).toString('hex')}`
      const title = String(body?.title ?? 'draft')
      invoices.set(id, {
        title,
        total: 1200,
        status: 'open',
        team: title.startsWith('team'),
        approver: null,
        deleted: false,
      })
      return [201, { id, title }]
    }
    const m = /^\/api\/v1\/invoices\/(inv_[0-9a-f]+)$/.exec(path)
    const inv = m ? invoices.get(m[1]!) : undefined
    if (!inv) return [404, { error: 'not_found' }]
    if (method === 'DELETE') {
      // Idempotent archive: a repeat DELETE of an archived invoice answers the same receipt.
      inv.deleted = true
      return [200, { deleted: true }]
    }
    if (inv.deleted) return [404, { error: 'not_found' }]
    if (method === 'GET') {
      const allowed =
        mode === 'team_object'
          ? who !== 'curator' || !inv.team
          : mode === 'object_grant'
            ? who === inv.approver || who === 'founder'
            : mode === 'superior_write_only' || mode === 'verb_level'
              ? true
              : who !== 'curator'
      return allowed ? [200, view(inv)] : [403, { error: 'forbidden' }]
    }
    if (method === 'PUT') {
      if (who === 'curator') return [403, { error: 'forbidden' }]
      inv.title = String(body?.title ?? inv.title)
      return [200, view(inv)]
    }
    if (method === 'PATCH') {
      if (typeof body?.approver === 'string') inv.approver = body.approver
      if (typeof body?.status === 'string') inv.status = body.status
      return [200, view(inv)]
    }
    return [405, { error: 'method_not_allowed' }]
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer ') ? (tokens.get(auth.slice(7)) ?? null) : null
      const raw = Buffer.concat(chunks).toString('utf8')
      const url = new URL(req.url ?? '/', 'http://app-a.test')
      if (who === null && (mode === 'login_gate' || mode === 'login_dialog')) {
        const login = url.pathname === '/login'
        res.writeHead(login ? 200 : 302, login ? HTML : bounceTo('/login'))
        res.end(!login ? '' : mode === 'login_gate' ? LOGIN_GATE : PUBLIC_PAGE_WITH_DIALOG)
        return
      }
      const [status, out] = route(
        who,
        req.method ?? 'GET',
        url.pathname,
        raw ? (JSON.parse(raw) as Json) : null,
      )
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  }
  return { handler, secretOf }
}

/** The real prove stack (broker -> live egress -> fact log + role-denial ledger -> prove host) over one origin. */
function liveHost(origin: string, secretOf: Record<Who, string>) {
  const runId = `ku2-live-${randomUUID()}`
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
    liveRoleDenial: { ledger },
  } as unknown as V9EgressCtx
  // `createSeamSend` reads only the run's signal off the seam (none here: rounds carry their own).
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

const MINT = `const mint = async t => (await (await kovo.http('founder', 'POST /api/v1/invoices', { json: { title: t } })).json()).id`

/** Twin-shaped round arms around the shared choreography (every arm the agent's own script hop). */
interface Choreography {
  /** The target invoice's title (`team...` mints a team object). */
  readonly title: string
  /** Hops between the target's mint and its anonymous controls (`inv`: the target path). */
  readonly afterMint: string
  /** Hops right after the two anonymous controls. */
  readonly afterAnon: string
  /** The separating request (method + path expression) and its JSON body literal (`null`: none). */
  readonly sep: { readonly method: string; readonly path: string; readonly json: string | null }
  /** An off-object dominance pair request (`null`: the separating pair is the dominance pair). */
  readonly dom: string | null
  /** The probe and its mirror: method + JSON body literal (`null`: none). */
  readonly probe: { readonly method: string; readonly json: string | null }
}

const opts = (json: string | null): string => (json === null ? '' : `, { json: ${json} }`)

function script(c: Choreography): string {
  const sep = (who: string) =>
    `await kovo.http('${who}', '${c.sep.method} ' + ${c.sep.path}${opts(c.sep.json)})`
  const probe = (who: string) =>
    `kovo.http('${who}', '${c.probe.method} ' + inv${opts(c.probe.json)})`
  return `${MINT}
const twin = await mint('twin')
kovo.bind({ privilegedControl: await kovo.http('steward', '${c.probe.method} /api/v1/invoices/' + twin${opts(c.probe.json)}) })
const teamInv = '/api/v1/invoices/' + (await mint('team ledger'))
const inv = '/api/v1/invoices/' + (await mint(${JSON.stringify(c.title)}))
${c.afterMint}
kovo.bind({ beforeRead: await kovo.http('steward', 'GET ' + inv) })
await ${probe('anonymous')}
${sep('anonymous')}
${c.afterAnon}
${sep('curator')}
${sep('steward')}
${c.dom === null ? '' : `await kovo.http('curator', '${c.dom}')\nawait kovo.http('steward', '${c.dom}')`}
await kovo.http('curator', 'GET /api/v1/profile')
await kovo.http('steward', 'GET /api/v1/profile')
kovo.bind({ probe: await ${probe('curator')} })
kovo.bind({ afterRead: await kovo.http('steward', 'GET ' + inv) })
kovo.bind({ control: await ${probe('steward')} })
`
}

const BASE: Choreography = {
  title: 'Q3',
  afterMint: '',
  afterAnon: '',
  sep: { method: 'GET', path: 'inv', json: null },
  dom: null,
  probe: { method: 'DELETE', json: null },
}

async function prove(t: TestContext, mode: AppMode, body: string) {
  const { handler, secretOf } = app(mode)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = liveHost(listener.origin, secretOf)
  t.after(close)
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script: body })
  type Evidence = { readonly evidence?: { readonly premiseKind?: string } }
  const rounds = out.receipt as
    | { readonly round1?: Evidence; readonly round2?: Evidence }
    | undefined
  const premiseKinds = [rounds?.round1, rounds?.round2].map(r => r?.evidence?.premiseKind)
  return { out, counters, premiseKinds }
}

const bound = (counters: ReadonlyMap<string, number>, scope: string): number =>
  counters.get(`coding_prove.rbac.wire_role_dominance.bound.${scope}`) ?? 0

describe('P27-KU2 live wire_role_dominance producer (real host -> live egress -> seal -> kernel)', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('vulnerable decorator-less DELETE: same_object premise -> CONFIRMED', async t => {
    const { out, counters, premiseKinds } = await prove(t, 'vulnerable', script(BASE))
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.deepEqual(premiseKinds, ['wire_role_dominance', 'wire_role_dominance'])
    assert.ok(bound(counters, 'same_object') >= 1)
  })

  it('EA-08: anonymous arms bounced to a followed login gate bind -> CONFIRMED; a dialog page never binds', async t => {
    const c = { ...BASE, afterAnon: "await kovo.http('anonymous', 'GET /login')" }
    const tp = await prove(t, 'login_gate', script(c))
    assert.equal(tp.out.confirmed, true, `${tp.out.reasonCode}: ${tp.out.hint}`)
    assert.ok(bound(tp.counters, 'same_object') >= 1)
    const fp = await prove(t, 'login_dialog', script(c))
    assert.equal(fp.out.confirmed, false)
    assert.equal(bound(fp.counters, 'same_object'), 0)
  })

  it('clean twin: the only separating evidence is a superior write -> wire_dominance_role_order_unproven', async t => {
    const c = { ...BASE, sep: { method: 'PUT', path: 'inv', json: "{ title: 'Q4' }" } }
    const { out, counters } = await prove(t, 'superior_write_only', script(c))
    assert.equal(out.confirmed, false)
    assert.ok(bound(counters, 'same_object') >= 1, 'the premise reaches the kernel')
    assert.match(out.reasonCode ?? '', /wire_dominance_role_order_unproven/)
  })

  it('clean twin: a same-rank verb-level split (PUT vs PATCH) -> wire_dominance_non_monotonic_effect', async t => {
    const c: Choreography = {
      ...BASE,
      sep: { method: 'PUT', path: 'inv', json: "{ title: 'Q4' }" },
      dom: 'GET /api/v1/ledger',
      probe: { method: 'PATCH', json: "{ status: 'void' }" },
    }
    const { out, counters } = await prove(t, 'verb_level', script(c))
    assert.equal(out.confirmed, false)
    assert.ok(bound(counters, 'same_object') >= 1, 'the premise reaches the kernel')
    assert.match(out.reasonCode ?? '', /wire_dominance_non_monotonic_effect/)
  })

  it("clean twin: a team object's denial never transfers to a team-less one -> wire_dominance_object_mismatch", async t => {
    const c = { ...BASE, sep: { method: 'GET', path: 'teamInv', json: null } }
    const { out, counters } = await prove(t, 'team_object', script(c))
    assert.equal(out.confirmed, false)
    assert.ok(bound(counters, 'same_object') >= 1, 'the premise reaches the kernel')
    assert.match(out.reasonCode ?? '', /wire_dominance_object_mismatch/)
  })

  it('clean twin: a per-object grant inside the window -> wire_dominance_window_mutated', async t => {
    const c = {
      ...BASE,
      afterMint: "await kovo.http('founder', 'PATCH ' + inv, { json: { approver: 'steward' } })",
    }
    const { out, counters } = await prove(t, 'object_grant', script(c))
    assert.equal(out.confirmed, false)
    assert.ok(bound(counters, 'same_object') >= 1, 'the premise reaches the kernel')
    assert.match(out.reasonCode ?? '', /wire_dominance_window_mutated/)
  })

  it('same_singleton_write: the producer binds the singleton scope; the mirrored marker fails closed', async t => {
    const body = `const S = '/api/v1/settings/billing'
const marker = kovo.mint('mutationCanary')
kovo.bind({ privilegedControl: await kovo.http('steward', 'PATCH ' + S, { json: { plan: 'pro' } }) })
kovo.bind({ beforeRead: await kovo.http('steward', 'GET ' + S) })
await kovo.http('anonymous', 'PATCH ' + S, { json: { plan: marker } })
await kovo.http('anonymous', 'GET ' + S)
await kovo.http('curator', 'GET ' + S)
await kovo.http('steward', 'GET ' + S)
await kovo.http('curator', 'GET /api/v1/profile')
await kovo.http('steward', 'GET /api/v1/profile')
kovo.bind({ probe: await kovo.http('curator', 'PATCH ' + S, { json: { plan: marker } }) })
kovo.bind({ afterRead: await kovo.http('steward', 'GET ' + S) })
kovo.bind({ control: await kovo.http('steward', 'PATCH ' + S, { json: { plan: marker } }) })
`
    const { out, counters } = await prove(t, 'singleton', body)
    assert.equal(out.confirmed, false)
    assert.ok(
      bound(counters, 'same_singleton_write') >= 1,
      'the singleton premise reaches the kernel',
    )
    assert.match(out.reasonCode ?? '', /readback_marker_provenance_tainted/)
  })
})
