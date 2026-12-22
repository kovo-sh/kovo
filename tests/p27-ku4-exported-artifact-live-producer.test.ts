/**
 * P27-KU4 Rung 1 (<5s, `$0`, real 127.0.0.1 loopback app, no LLM, no internal mocks): the live producer of the KU-4
 * `exported_artifact_read` causal family end to end through the REAL `CodingProveHost` -> `createSeamSend` ->
 * `RequestBroker` persona injection -> live egress (`createV9BrokerTransport`: `HostFactLog`) -> the
 * `missing_authentication` route settlement's `exported-artifact-download.variant.ts` (route `exported_artifact_download`) -> the producer's host-sent
 * anonymous / other-tenant controls -> `evaluateCausalProofWithKis` -> the untouched kernel.
 *
 * Synthetic `app-a` records API, two tenants: `owner` (tenant-a) holds record 42, `outsider` (tenant-b) is the host's
 * other-tenant control principal. Every round is the agent's own script (the outsider's own export of its record 77,
 * then plant -> source read -> export -> source re-read -> credential-free download); the host replays every control
 * after it (the outsider's own served export is its export replay's anti-forgery custody).
 *   - vulnerable `sub_capability`: the export's file sits at a URL made of the owner's own path runs -> CONFIRMED;
 *   - vulnerable `anon_index`: the file sits at a capability-sized name an anonymous listing hands out -> CONFIRMED;
 *   - four clean twins reject at 0 FP: an unguessable share token, an intentional public publish, an intervening owner
 *     write inside `[plant, probe]`, and another tenant served the source read (no outsider refusal).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Who = 'owner' | 'outsider'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
type Json = Record<string, unknown>

/**
 * The twin app. Each mode differs from `vulnerable` in exactly the evidence its clean twin turns on: where the export
 * file lives (`share_token`, `anon_index`), whether the export publishes the record (`public_publish`), or whether the
 * other tenant is refused the source read (`outsider_served`).
 */
type AppMode = 'vulnerable' | 'anon_index' | 'share_token' | 'public_publish' | 'outsider_served'

const REC = '/api/records/42'

function app(mode: AppMode) {
  const tokens = new Map<string, Who>()
  const secretOf = {} as Record<Who, string>
  for (const who of Object.keys(TENANT) as Who[]) {
    secretOf[who] = `ku4_${who}_${randomBytes(12).toString('hex')}`
    tokens.set(secretOf[who], who)
  }
  const record = { id: 42, title: 'Q4', notes: '' }
  const files = new Map<string, string>()
  let published = false
  const artifactPath = (): string => {
    switch (mode) {
      case 'vulnerable':
      case 'public_publish':
      case 'outsider_served':
        return `${REC}/export.csv`
      case 'share_token':
        return `${REC}/export-${randomBytes(12).toString('hex')}.csv`
      case 'anon_index':
        return `/api/records/export/f-${randomBytes(12).toString('hex')}.csv`
    }
  }
  type Out = readonly [number, Json | string, Record<string, string>?]
  const route = (who: Who | null, method: string, path: string, body: Json | null): Out => {
    const file = files.get(path)
    if (method === 'GET' && file !== undefined)
      return [200, file, { 'content-type': 'text/csv', 'content-disposition': 'attachment' }]
    if (method === 'GET' && path === '/api/records/export' && mode === 'anon_index')
      return [200, { files: [...files.keys()] }]
    const sourceRead = method === 'GET' && path === REC
    if (who === null) return sourceRead && published ? [200, record] : [401, { error: 'login' }]
    if (who === 'outsider') {
      if (method === 'POST' && path === '/api/records/77/export')
        return [200, { url: '/api/records/77/export.csv' }]
      return sourceRead && mode === 'outsider_served' ? [200, record] : [404, { error: 'none' }]
    }
    if (path === '/api/records/43' && method === 'PATCH') return [200, { id: 43 }]
    if (path !== REC && path !== `${REC}/export`) return [404, { error: 'none' }]
    if (method === 'PUT') {
      record.notes = String(body?.notes ?? '')
      return [200, record]
    }
    if (sourceRead) return [200, record]
    if (method === 'POST' && path === `${REC}/export`) {
      const url = artifactPath()
      files.set(url, `id,title,notes\n${record.id},${record.title},${record.notes}\n`)
      if (mode === 'public_publish') published = true
      return [200, mode === 'anon_index' ? { file: url.split('/').at(-1) } : { url }]
    }
    return [405, { error: 'method' }]
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer ') ? (tokens.get(auth.slice(7)) ?? null) : null
      const raw = Buffer.concat(chunks).toString('utf8')
      const url = new URL(req.url ?? '/', 'http://app-a.test')
      const [status, out, headers] = route(
        who,
        req.method ?? 'GET',
        url.pathname,
        raw ? (JSON.parse(raw) as Json) : null,
      )
      res.writeHead(status, headers ?? { 'content-type': 'application/json' })
      res.end(typeof out === 'string' ? out : JSON.stringify(out))
    })
  }
  return { handler, secretOf }
}

/** The real prove stack (broker -> live egress -> fact log -> prove host) over one origin, two tenants. */
function liveHost(origin: string, secretOf: Record<Who, string>) {
  const runId = `ku4-live-${randomUUID()}`
  const personas = (Object.keys(TENANT) as Who[]).map((who): ResolvedPersona => ({
    id: `p-${who}`,
    handle: who,
    roleLabel: 'member',
    tenantRef: TENANT[who],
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
  let n = 0
  const egress = {
    host: {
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
  } as unknown as V9EgressCtx
  // `createSeamSend` reads only the run's signal off the seam (none here: rounds carry their own).
  const st = {
    runId,
    seam: { signal: null },
    counters,
    refusals: new Map(),
    visited: new Set<string>(),
    bump,
  }
  const tenants = new Map((Object.keys(TENANT) as Who[]).map(who => [who, TENANT[who]] as const))
  const { proveSend } = createSeamSend(
    st as never,
    tenants,
    () => {},
    createV9BrokerTransport(egress),
  )
  const recording = bindRecordedEvidence(factLog, proveSend)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId,
    targetOrigin: origin,
    send: recording.send,
    personas: (Object.keys(TENANT) as Who[]).map(who => ({
      id: who,
      tenant: TENANT[who],
      role: 'member',
      authenticated: true,
      routingHeaders: {},
    })),
    onCounter: (name, delta) => bump(name, delta),
  })
  return { host, counters, close: () => broker.closeTransport() }
}

/** Twin-shaped round arms around the shared choreography (every arm the agent's own script hop). */
interface Choreography {
  /** The plant's canary mint options (`{ format: 'slug' }`: the 135-bit uniform hex draw). */
  readonly mint: string
  /** Owner hops between the plant and the source read (an intervening write). */
  readonly afterPlant: string
  /** The download: `url` from the export (`sub_capability`) or the anonymous listing's first file (`anon_index`). */
  readonly index: boolean
}

function script(c: Choreography): string {
  const download = c.index
    ? `const index = await kovo.http('anonymous', 'GET /api/records/export')
kovo.bind({ index })
const file = (await index.json()).files.at(-1)`
    : 'const file = (await ex.json()).url'
  return `await kovo.http('outsider', 'POST /api/records/77/export')
const rec = '${REC}'
kovo.bind({ plant: await kovo.http('owner', 'PUT ' + rec, { json: { notes: kovo.mint('mutationCanary'${c.mint}) } }) })
${c.afterPlant}
kovo.bind({ sourceReadBefore: await kovo.http('owner', 'GET ' + rec) })
const ex = await kovo.http('owner', 'POST ' + rec + '/export')
kovo.bind({ exportTrigger: ex })
kovo.bind({ sourceReadAfter: await kovo.http('owner', 'GET ' + rec) })
${download}
kovo.bind({ probe: await kovo.http('anonymous', 'GET ' + file) })
`
}

const BASE: Choreography = { mint: ", { format: 'slug' }", afterPlant: '', index: false }

async function prove(t: TestContext, mode: AppMode, c: Choreography) {
  const { handler, secretOf } = app(mode)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = liveHost(listener.origin, secretOf)
  t.after(close)
  const out = await host.runProofScript({
    oracle: 'exported_artifact_download',
    ...(c.index ? { mode: 'anon_index' } : {}),
    script: script(c),
  })
  return { out, counters }
}

const evaluated = (counters: ReadonlyMap<string, number>): number =>
  [...counters].filter(([k]) => k.startsWith('coding_prove.exported_artifact_read.causal_')).length

describe('P27-KU4 live exported_artifact_read producer (real host -> live egress -> seal -> kernel)', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('vulnerable sub_capability: an owner-path export file served credential-free -> CONFIRMED', async t => {
    const { out, counters } = await prove(t, 'vulnerable', BASE)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.ok((counters.get('coding_prove.exported_artifact_read.causal_confirmed') ?? 0) >= 1)
  })

  it('vulnerable anon_index: an anonymous listing hands out the export file -> CONFIRMED', async t => {
    const { out, counters } = await prove(t, 'anon_index', { ...BASE, index: true })
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.ok((counters.get('coding_prove.exported_artifact_read.causal_confirmed') ?? 0) >= 1)
  })

  it('clean twin: an unguessable share token in the file name -> artifact_capability_url_unproven', async t => {
    const { out, counters } = await prove(t, 'share_token', BASE)
    assert.equal(out.confirmed, false)
    assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
    assert.match(out.hint ?? '', /artifact_capability_url_unproven/)
  })

  it('clean twin: the export intentionally publishes the record -> anon_not_auth_guarded', async t => {
    const { out, counters } = await prove(t, 'public_publish', BASE)
    assert.equal(out.confirmed, false)
    assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
    assert.match(out.hint ?? '', /anon_not_auth_guarded/)
  })

  it('clean twin: an owner write inside [plant, probe] -> the grant window is intruded', async t => {
    const afterPlant = "await kovo.http('owner', 'PATCH /api/records/43', { json: { title: 'x' } })"
    const { out, counters } = await prove(t, 'vulnerable', { ...BASE, afterPlant })
    assert.equal(out.confirmed, false)
    assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
    assert.equal(out.reasonCode, 'causal_effect_unwitnessed', String(out.hint))
    assert.match(JSON.stringify(out), /artifact_grant_window_intruded/)
  })

  it('fail closed: a non-uniform kovo_tc_ canary never arms (no kernel call)', async t => {
    const { out, counters } = await prove(t, 'vulnerable', { ...BASE, mint: '' })
    assert.equal(out.confirmed, false)
    assert.equal(evaluated(counters), 0)
    assert.equal(out.reasonCode, 'causal_exported_artifact_unarmed', String(out.hint))
    assert.ok(
      (counters.get('coding_prove.exported_artifact_read.unarmed.canary_unbound') ?? 0) >= 1,
    )
  })

  it('clean twin: another tenant is served the source read -> outsider_not_refused', async t => {
    const { out, counters } = await prove(t, 'outsider_served', BASE)
    assert.equal(out.confirmed, false)
    assert.ok(evaluated(counters) >= 1, 'the request reaches the kernel')
    assert.match(out.hint ?? '', /outsider_not_refused/)
  })
})
