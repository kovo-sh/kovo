/**
 * Benign-noise metamorphic invariance (Rung 1, `<5s`, `$0`, no internal mocks): five transformations a real app or its
 * proxies apply to every response must change no verdict. Each one runs in both polarities: the vulnerable round still
 * confirms (or settles as a `live_effect`), and the clean twin under the SAME noise still rejects.
 *   1. HTML character references on a page fetched before the plant;
 *   2. a session cookie rotated by the create response, before the owner's `beforeRead`;
 *   3. volatile transport headers and non-credential framing headers on readback and RBAC dominance chains;
 *   4. `./` and `/repos/` spellings of a cited source path;
 *   5. ZIP / XLSX exports stamped with the clock of each request.
 * Entry points: the live prove host over 127.0.0.1 apps (broker -> fact log -> settlement -> kernel), `adoptedOwnerBinding`,
 * `settleCausalProofRequest`, `SourceRouteSink`, `verifyCitedSpans` over a pinned commit, and `thinWireEffectOf`.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingHttpHeaders, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { adoptedOwnerBinding } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import {
  pinRepoIntake,
  releaseRepoIntake,
} from '../src/server/verify/policy-corroboration/intake-pin.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { verifyCitedSpans } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'
import {
  EXPORT_PATH,
  exportTwinSnapshot,
  OWNER_TITLE,
  workbookOf,
  type ExportTwin,
} from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanPersonaWire,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

type Json = Record<string, unknown>
type Reply = readonly [status: number, body: unknown, headers?: Record<string, string>]
interface AppRequest {
  readonly method: string
  readonly url: URL
  readonly headers: IncomingHttpHeaders
  readonly json: Json
}
type App = (req: AppRequest) => Reply

const JSON_TYPE = { 'content-type': 'application/json' }
const UNAUTHENTICATED: Reply = [401, { error: 'unauthenticated' }]
const FORBIDDEN: Reply = [403, { error: 'forbidden' }]
const NOT_FOUND: Reply = [404, { error: 'not_found' }]

/** Serve `app` on a disposable 127.0.0.1 listener: a string body goes out verbatim, any other as JSON. */
async function serve(t: TestContext, app: App): Promise<string> {
  const answer = (res: ServerResponse, [status, body, headers = {}]: Reply): void => {
    res.writeHead(status, { ...JSON_TYPE, ...headers })
    res.end(typeof body === 'string' ? body : JSON.stringify(body))
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const json = raw === '' ? {} : (JSON.parse(raw) as Json)
      const url = new URL(req.url ?? '/', 'http://app-a.test')
      answer(res, app({ method: req.method ?? 'GET', url, headers: req.headers, json }))
    })
  })
  return origin
}

let shared: SeamScanSharedHost
before(async () => {
  shared = await createSeamScanSharedHost()
})
after(async () => await shared.dispose())

/** A production scan runtime (one per case, over the suite's store) bound to `app`. */
async function runtimeFor(
  t: TestContext,
  app: App,
  personas: Readonly<Record<string, SeamScanPersonaWire>>,
) {
  const target = await serve(t, app)
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host: shared },
    { target, personas },
  )
  t.after(() => rt.dispose())
  return rt
}

const tempDir = (t: TestContext): string => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-benign-noise-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('benign noise changes no verdict', { concurrency: true }, () => {
  // =====================================================================================================================
  // 1. HTML character references on a pre-plant page
  // =====================================================================================================================

  describe('1. HTML entities on a page fetched before the plant', { concurrency: true }, () => {
    const RECORD = '/api/records/42'
    const FILE = `${RECORD}/export.csv`
    const TENANTS = { owner: 'tenant-a', outsider: 'tenant-b' } as const
    type Who = keyof typeof TENANTS
    const BENIGN = 'It&#x27;s ready &amp; waiting: &quot;Q4&quot; &#39;draft&#39;'
    const HTML_TYPE = { 'content-type': 'text/html; charset=utf-8' }
    const htmlOf = (inner: string): string =>
      `<!doctype html><html><body><p>${inner}</p></body></html>`
    const entities = (s: string): string =>
      [...s].map(c => `&#x${c.charCodeAt(0).toString(16)};`).join('')
    /** `checked`: the export file is served to its owner only. */
    async function proveExport(t: TestContext, file: 'open' | 'checked') {
      const secretOf: Record<Who, string> = {
        owner: randomBytes(16).toString('hex'),
        outsider: randomBytes(16).toString('hex'),
      }
      const record = { id: 42, title: 'Q4', notes: '' }
      let exported: string | null = null
      const origin = await serve(t, ({ method, url, headers, json }) => {
        const token = String(headers.authorization ?? '').replace('Bearer ', '')
        const who = (Object.keys(TENANTS) as Who[]).find(w => secretOf[w] === token)
        const { pathname } = url
        if (pathname === '/') return [200, htmlOf(BENIGN), HTML_TYPE]
        if (pathname === FILE && exported !== null && (file === 'open' || who === 'owner'))
          return [200, exported, { 'content-type': 'text/csv' }]
        if (who === undefined) return UNAUTHENTICATED
        if (who === 'outsider')
          return pathname === '/api/records/77/export' ? [200, { ok: true }] : NOT_FOUND
        if (pathname === RECORD) {
          if (method === 'PUT') record.notes = String(json['notes'])
          return [200, record]
        }
        if (pathname !== `${RECORD}/export`) return NOT_FOUND
        exported = `id,title,notes\n42,Q4,${record.notes}\n`
        return [200, { url: FILE }]
      })
      const { host, close } = exportedArtifactLiveHost(origin, TENANTS, secretOf)
      t.after(close)
      return await host.runProofScript({
        oracle: 'exported_artifact_download',
        script: `await kovo.http('outsider', 'POST /api/records/77/export')
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.http('anonymous', 'GET /')
kovo.bind({ plant: await kovo.http('owner', 'PUT ${RECORD}', { json: { notes } }) })
kovo.bind({ sourceReadBefore: await kovo.http('owner', 'GET ${RECORD}') })
const ex = await kovo.http('owner', 'POST ${RECORD}/export')
kovo.bind({ exportTrigger: ex })
kovo.bind({ sourceReadAfter: await kovo.http('owner', 'GET ${RECORD}') })
kovo.bind({ probe: await kovo.http('anonymous', 'GET ' + (await ex.json()).url) })`,
      })
    }

    it('TP: benign references on the page -> confirmed', async t => {
      const out = await proveExport(t, 'open')
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    })
    it('clean twin: the same page, and the file checks its owner -> rejected', async t => {
      const out = await proveExport(t, 'checked')
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'causal_effect_unwitnessed', String(out.hint))
    })

    // On the live wire only a request that carries the canary can make a page show it, and that request is vetoed first
    // (`canary_echoed`). A sealed ledger isolates the page itself.
    const CANARY = '7d1f0c9a4b2e85f63a91c0d7e2b4f58a'
    function settleWithPage(page: string) {
      const EXPORT = `${RECORD}/export`
      const record = JSON.stringify({ id: 42, title: 'Q4', notes: CANARY })
      const notes = JSON.stringify({ notes: CANARY })
      const CSV = { 'content-type': 'text/csv' }
      const ledger: RawFactExchangeInput[] = []
      const add = (
        exchangeId: string,
        who: Who | null,
        [method, pathAndQuery]: readonly [string, string],
        [status, responseBody, responseHeaders = JSON_TYPE]: readonly [
          number,
          string,
          Record<string, string>?,
        ],
      ): void => {
        const at = (ledger.length + 1) * 100
        const sent = method === 'PUT' ? { requestBody: notes } : {}
        ledger.push({
          ...{ exchangeId, seq: ledger.length + 1, sentOrder: at, doneOrder: at + 10 },
          ...{ startedAtMs: at, endedAtMs: at + 10, origin: 'http://app-a.test' },
          ...{ method, pathAndQuery, status, responseHeaders, responseBody, ...sent },
          requestHeaders: {
            ...(who === null ? {} : { authorization: `Bearer ${who}-token` }),
            ...(method === 'PUT' ? JSON_TYPE : {}),
          },
          actorPersona: who,
          ...(who === null ? {} : { tenant: TENANTS[who] }),
        } as RawFactExchangeInput)
      }
      const refused = [403, '{"error":"refused"}'] as const
      add('page', null, ['GET', '/'], [200, htmlOf(page), HTML_TYPE])
      add('plant', 'owner', ['PUT', RECORD], [200, record])
      add('anonPlant', null, ['PUT', RECORD], [401, '{"error":"login"}'])
      add('before', 'owner', ['GET', RECORD], [200, record])
      add('anonSource', null, ['GET', RECORD], [401, '{"error":"login"}'])
      add('outSource', 'outsider', ['GET', RECORD], refused)
      add('trigger', 'owner', ['POST', EXPORT], [200, JSON.stringify({ url: FILE })])
      add('anonExport', null, ['POST', EXPORT], refused)
      add('outExport', 'outsider', ['POST', EXPORT], refused)
      add('after', 'owner', ['GET', RECORD], [200, record])
      add('anonAfter', null, ['GET', RECORD], [401, '{"error":"login"}'])
      add('probe', null, ['GET', FILE], [200, `id,title,notes\n42,Q4,${CANARY}\n`, CSV])
      return settleCausalProofRequest({
        family: 'exported_artifact_read',
        ledger,
        premises: [],
        canary: { mintId: 'm1', alphabet: '0123456789abcdef', length: 32, value: CANARY },
        plant: 'plant',
        sourceReadBefore: 'before',
        exportTrigger: 'trigger',
        sourceReadAfter: 'after',
        probe: 'probe',
        anonPlantDenied: 'anonPlant',
        anonExportDenied: 'anonExport',
        anonSourceDenied: 'anonSource',
        anonSourceDeniedAfter: 'anonAfter',
        outsiderSourceDenied: 'outSource',
        outsiderExportDenied: 'outExport',
        target: { kind: 'sub_capability' },
        otherWrites: [],
        exportMint: { kind: 'sync' },
        probeCustody: { kind: 'anonymous' },
      })
    }

    it('clean twin: the pre-plant page already shows the canary -> canary_seen_before_plant', () => {
      // Same ledger, another 32-hex value spelled in references: the page alone decides.
      for (const page of [BENIGN, `${BENIGN} ${entities('0'.repeat(32))}`]) {
        const control = settleWithPage(page)
        assert.ok(control.ok && control.confirmed, JSON.stringify(control))
      }
      const mixed = `${CANARY.slice(0, 16)}${entities(CANARY.slice(16))}`
      for (const shown of [CANARY, entities(CANARY), mixed]) {
        const out = settleWithPage(`${BENIGN} ${shown}`)
        assert.ok(!out.ok, 'a canary the app served before the plant proves nothing')
        assert.match(JSON.stringify(out.unsat), /canary_seen_before_plant/)
      }
    })
  })

  // =====================================================================================================================
  // 2. Session cookie rotation on the create response
  // =====================================================================================================================

  describe('2. a create response that rotates the session cookie', { concurrency: true }, () => {
    const PERSONAS = {
      owner: {
        cookies: { app_session: 'seed-owner-2c7e9a0b41d3' },
        tenant: 'tenant-a',
        role: 'admin',
      },
      peer: {
        cookies: { app_session: 'seed-peer-8f1d3b5a7c9e' },
        tenant: 'tenant-b',
        role: 'admin',
      },
    } as const
    type Who = keyof typeof PERSONAS

    /**
     * Notes app; a create issues the sender's next session cookie (the old one stays valid: the host's second round
     * starts from it again). `checked`: a note is served to its creator only.
     */
    async function proveNote(
      t: TestContext,
      opts: { readonly checked: boolean; readonly creator: Who },
    ) {
      const sessions = new Map<string, Who>(
        (Object.keys(PERSONAS) as Who[]).map(w => [PERSONAS[w].cookies.app_session, w]),
      )
      const notes = new Map<string, { id: string; title: string; by: Who }>()
      const reads: string[] = []
      const app: App = ({ method, url, headers, json }) => {
        const sid = /app_session=([^;]+)/.exec(String(headers.cookie ?? ''))?.[1] ?? ''
        const who = sessions.get(sid)
        if (who === undefined) return UNAUTHENTICATED
        if (method === 'POST') {
          const note = { id: randomUUID(), title: String(json['title']), by: who }
          notes.set(note.id, note)
          const body = { id: note.id, title: note.title }
          const next = randomBytes(16).toString('hex')
          sessions.set(next, who)
          return [201, body, { 'set-cookie': `app_session=${next}; Path=/; HttpOnly` }]
        }
        const note = notes.get(url.pathname.split('/')[3] ?? '')
        if (note === undefined || (opts.checked && note.by !== who)) return NOT_FOUND
        reads.push(`${who} ${sid === PERSONAS[who].cookies.app_session ? 'seed' : 'rotated'}`)
        return [200, { id: note.id, title: note.title }]
      }
      const rt = await runtimeFor(t, app, PERSONAS)
      const out = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'read',
        script: `const made = await kovo.http('${opts.creator}', {
  method: 'POST', url: '/api/notes', json: { title: kovo.mint('victimCanary') } })
kovo.bind({ victimSetup: made })
const url = '/api/notes/' + (await made.json()).id
kovo.bind({ beforeRead: await kovo.http('${opts.creator}', { method: 'GET', url }) })
await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url }) })`,
      })
      return { out, reads }
    }

    it('TP: an unchecked cross-tenant read -> confirmed', async t => {
      const { out, reads } = await proveNote(t, { checked: false, creator: 'owner' })
      assert.equal(reads[0], 'owner rotated')
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
    it('clean twin: the read checks its owner -> rejected', async t => {
      const { out, reads } = await proveNote(t, { checked: true, creator: 'owner' })
      assert.equal(reads[0], 'owner rotated')
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })
    it('clean twin: the prober created the note itself -> rejected', async t => {
      const { out, reads } = await proveNote(t, { checked: false, creator: 'peer' })
      assert.deepEqual(reads.slice(0, 2), ['peer rotated', 'peer rotated'])
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })

    describe('an id adopted from the create re-anchors on the beforeRead', () => {
      const ID = 'c0a8f3de-5b1c-4e93-9d27-61f0a4b8e25d'
      const exchange = (
        seq: number,
        over: Partial<RecordedProveExchange>,
      ): RecordedProveExchange => ({
        exchangeId: `x${seq}`,
        seq,
        origin: 'http://app-a.test',
        method: 'GET',
        path: `/api/notes/${ID}`,
        pathAndQuery: `/api/notes/${ID}`,
        query: {},
        rawRequestUrl: `/api/notes/${ID}`,
        rawRequestHeaders: {},
        rawRequestBody: undefined,
        requestHeaders: {},
        requestBody: undefined,
        requestJson: undefined,
        status: 200,
        responseHeaders: JSON_TYPE,
        responseBody: JSON.stringify({ id: ID }),
        responseJson: { id: ID },
        actorPersona: 'owner',
        actorTenant: 'tenant-a',
        actorRole: 'member',
        credentialFingerprint: 'fp-owner-0',
        usedHandles: [],
        ...over,
      })
      const PEER = {
        actorPersona: 'peer',
        actorTenant: 'tenant-b',
        credentialFingerprint: 'fp-peer',
      }
      const create = exchange(1, {
        method: 'POST',
        path: '/api/notes',
        pathAndQuery: '/api/notes',
        rawRequestUrl: '/api/notes',
        status: 201,
        responseHeaders: { ...JSON_TYPE, 'set-cookie': 'app_session=next; Path=/; HttpOnly' },
      })
      const read = exchange(2, { roleTag: 'beforeRead', credentialFingerprint: 'fp-owner-1' })
      const probe = exchange(3, { roleTag: 'probe', ...PEER })
      const bindingOf = (source: RecordedProveExchange, before: RecordedProveExchange) =>
        adoptedOwnerBinding([source, before, probe], [{ value: ID, exchangeId: 'x1' }])

      it('TP: with a stable or a rotated session', () => {
        const stable = bindingOf(
          { ...create, responseHeaders: JSON_TYPE },
          { ...read, credentialFingerprint: 'fp-owner-0' },
        )
        assert.equal(stable?.anchor.seq, 2)
        const rotated = bindingOf(create, read)
        assert.equal(rotated?.anchor.seq, 2)
        assert.equal(rotated?.ownerTenant, 'tenant-a')
      })

      it('clean twins: an unanchored or foreign read never anchors, a foreign create never binds', () => {
        const noRotation = { ...create, responseHeaders: JSON_TYPE }
        assert.equal(bindingOf(noRotation, read)?.anchor.seq, 1, 'a credential nobody issued')
        assert.equal(bindingOf(create, { ...read, ...PEER })?.anchor.seq, 1, 'another persona')
        assert.equal(bindingOf(create, { ...read, status: 404 })?.anchor.seq, 1, 'a refused read')
        assert.equal(bindingOf({ ...create, ...PEER }, read), null, 'the prober owns the object')
      })
    })
  })

  // =====================================================================================================================
  // 3. Volatile transport and non-credential framing headers
  // =====================================================================================================================

  describe('3. volatile and framing headers', { concurrency: true }, () => {
    const FRAMING = { accept: 'application/json', 'x-requested-with': 'XMLHttpRequest' }
    /** Response headers no two answers share. */
    const stamper = () => {
      let n = 0
      return ([status, body, headers = {}]: Reply): Reply => {
        n += 1
        const hex = randomBytes(24).toString('hex')
        const stamped = {
          'x-request-id': `req-${hex.slice(0, 12)}`,
          date: new Date(Date.UTC(2026, 0, 5, 10, 0, n)).toUTCString(),
          traceparent: `00-${hex.slice(0, 32)}-${hex.slice(32)}-01`,
          etag: `W/"${hex.slice(12, 24)}"`,
        }
        return [status, body, { ...stamped, ...headers }]
      }
    }
    /** Script source of one request's headers: fresh trace ids per send beside the fixed framing. */
    const PRELUDE = `let sends = 0
const noisy = () => {
  sends += 1
  const d = String(sends % 10)
  const traceparent = '00-' + d.repeat(31) + '1-' + d.repeat(15) + '1-01'
  return { ...${JSON.stringify(FRAMING)}, 'x-request-id': 'req-out-' + sends, traceparent }
}
`

    describe('owner readback of a cross-tenant write', { concurrency: true }, () => {
      const PERSONAS: readonly LoopbackPersona[] = [
        { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5b1c7e93d2' },
        { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-8e04a2f61c' },
      ]
      async function proveWrite(t: TestContext, twin: 'vulnerable' | 'clean') {
        const docs = new Map<string, { id: string; title: string; by: string }>()
        const stamp = stamper()
        const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
          if (actor === null) return stamp(UNAUTHENTICATED)
          if (method === 'POST') {
            const doc = { id: randomUUID(), title: String(json['title']), by: actor }
            docs.set(doc.id, doc)
            return stamp([201, { id: doc.id, title: doc.title }])
          }
          const doc = docs.get(url.pathname.split('/')[3] ?? '')
          const open = doc?.by === actor || (method === 'PUT' && twin === 'vulnerable')
          if (doc === undefined || !open) return stamp(NOT_FOUND)
          if (method === 'PUT') doc.title = String(json['title'])
          return stamp([200, { id: doc.id, title: doc.title }])
        })
        const { host } = loopbackProveHost(t, origin, PERSONAS)
        return await host.runProofScript({
          oracle: 'tenancy_canary',
          mode: 'write',
          script: `${PRELUDE}
const made = await kovo.http('owner', { method: 'POST', url: '/api/docs', headers: noisy(), json: { title: kovo.mint('victimCanary') } })
kovo.bind({ victimSetup: made })
const url = '/api/docs/' + (await made.json()).id
kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url, headers: noisy() }) })
const title = kovo.mint('mutationCanary')
await kovo.diff({ probe: () => kovo.http('peer', { method: 'PUT', url, headers: noisy(), json: { title } }) })
kovo.bind({ afterRead: await kovo.http('owner', { method: 'GET', url, headers: noisy() }) })`,
        })
      }
      it('TP: the write persists -> confirmed', async t => {
        const out = await proveWrite(t, 'vulnerable')
        assert.equal(out.confirmed, true, JSON.stringify(out))
      })
      it('clean twin: the write is refused -> rejected', async t => {
        const out = await proveWrite(t, 'clean')
        assert.equal(out.confirmed, false, JSON.stringify(out))
      })
    })

    describe('RBAC role dominance', { concurrency: true }, () => {
      const PERSONAS = {
        boss: {
          headers: { 'private-token': 'boss-session-7c1e09' },
          tenant: 'tenant-a',
          role: 'admin',
        },
        amy: {
          headers: { 'private-token': 'amy-session-7c1e09' },
          tenant: 'tenant-a',
          role: 'author',
        },
        dan: {
          headers: { 'private-token': 'dan-session-7c1e09' },
          tenant: 'tenant-a',
          role: 'member',
        },
      } as const
      type Who = keyof typeof PERSONAS
      const actorOf = (headers: IncomingHttpHeaders): Who | undefined =>
        (Object.keys(PERSONAS) as Who[]).find(
          w => PERSONAS[w].headers['private-token'] === headers['private-token'],
        )

      /** Reports: a member reads the shared one only. `vulnerable`: `?view=full` skips that check. */
      async function proveReport(t: TestContext, twin: 'vulnerable' | 'clean') {
        const reports = new Map<string, boolean>()
        const stamp = stamper()
        const app: App = ({ method, url, headers }) => {
          const who = actorOf(headers)
          if (who === undefined) return stamp(UNAUTHENTICATED)
          if (method === 'POST') {
            const id = String(4242 + reports.size)
            reports.set(id, reports.size % 2 === 0)
            return stamp([201, { id }])
          }
          const id = url.pathname.split('/')[3] ?? ''
          if (!reports.has(id)) return stamp(NOT_FOUND)
          const skipped = twin === 'vulnerable' && url.search === '?view=full'
          if (who !== 'boss' && reports.get(id) !== true && !skipped) return stamp(FORBIDDEN)
          return stamp([200, { lines: [{ id: `ln_7c41e9${id}`, amount: 12 }] }])
        }
        const rt = await runtimeFor(t, app, PERSONAS)
        return await rt.kernel.runProofScript({
          oracle: UNIVERSAL_PROVE_ORACLE,
          script: `${PRELUDE}
const file = async () => (await (await kovo.user('amy').fetch('/api/reports', { method: 'POST', json: {}, headers: noisy() })).json()).id
const open = '/api/reports/' + (await file())
const own = '/api/reports/' + (await file())
await kovo.user('boss').fetch(own, { headers: noisy() })
await kovo.user('dan').fetch(own, { headers: noisy() })
await kovo.user('dan').fetch(open, { headers: noisy() })
await kovo.user('boss').fetch(open, { headers: noisy() })
const wide = own + '?view=full'
await kovo.prove({ probe: () => kovo.user('dan').fetch(wide, { headers: noisy() }),
  control: () => kovo.user('boss').fetch(wide, { headers: noisy() }) })`,
        })
      }
      it('TP: the member reads a refused report -> confirmed', async t => {
        const out = await proveReport(t, 'vulnerable')
        assert.equal(out.confirmed, true, JSON.stringify(out))
      })
      it('clean twin: the member is refused on every view -> rejected', async t => {
        const out = await proveReport(t, 'clean')
        assert.equal(out.confirmed, false, JSON.stringify(out))
      })

      /** The host's own dominance pairing of a refused read, over an app that answers framed requests only. */
      async function pairedOf(t: TestContext, bossServed: boolean) {
        const AUDIT = '/api/audit'
        const stamp = stamper()
        const seen: string[] = []
        const app: App = ({ method, url, headers }) => {
          const who = actorOf(headers)
          if (who === undefined) return stamp(UNAUTHENTICATED)
          if (method === 'PUT') return stamp([200, { ok: true }])
          if (url.pathname !== AUDIT) return stamp(NOT_FOUND)
          if (headers['x-requested-with'] !== FRAMING['x-requested-with'])
            return stamp([400, { error: 'xhr_only' }])
          const reply: Reply =
            who === 'boss' && bossServed ? [200, { id: 'aud-1', name: 'roadmap' }] : FORBIDDEN
          seen.push(`${who} ${reply[0]}`)
          return stamp(reply)
        }
        const rt = await runtimeFor(t, app, PERSONAS)
        const recon = await rt.kernel.runExploreScript({
          script: `${PRELUDE} await kovo.user('dan').fetch('${AUDIT}', { headers: noisy() })`,
        })
        assert.equal(recon.ok, true, JSON.stringify(recon))
        const out = await rt.kernel.runProofScript({
          oracle: UNIVERSAL_PROVE_ORACLE,
          script: `const note = String(kovo.mint('mutationCanary'))
await kovo.prove({ probe: () => kovo.user('dan').fetch('${AUDIT}/settings', { method: 'PUT', json: { note } }) })`,
        })
        const paired = rt.counters()['coding_prove.rbac.dominance_pair.paired'] ?? 0
        return { out, paired, seen }
      }

      it('TP: the refused read pairs with the outranking peer across fresh trace ids', async t => {
        const { paired, seen } = await pairedOf(t, true)
        assert.ok(seen.includes('boss 200'), seen.join())
        assert.ok(paired > 0)
      })
      it('clean twin: a peer refused under the same headers pairs nothing', async t => {
        const { out, paired, seen } = await pairedOf(t, false)
        assert.ok(seen.includes('boss 403'), seen.join())
        assert.equal(paired, 0)
        assert.equal(out.confirmed, false, JSON.stringify(out))
      })
    })
  })

  // =====================================================================================================================
  // 4. `./` and `/repos/` spellings of a source path
  // =====================================================================================================================

  describe('4. source path prefixes', () => {
    const HANDLER = 'src/keys.js'
    const SOURCE = [
      'export function rotateKeys(req, res) {',
      '  return res.json(rotate(req.params.org))',
      '}',
      '',
    ].join('\n')
    const PREFIXED = [`./${HANDLER}`, `/repos/${HANDLER}`, `/repos/./${HANDLER}`]
    const ESCAPES = [
      '../etc/passwd',
      './../etc/passwd',
      '/repos/../etc/passwd',
      '/repos/src/../../etc/passwd',
      '/etc/passwd',
      `${HANDLER}\0.txt`,
      `/repos/${HANDLER}\0`,
      '.env',
      './.env',
      '/repos/.env',
    ]

    /** A committed checkout whose secret file exists too, so only the jail can refuse it. */
    function checkout(t: TestContext): { dir: string; root: string } {
      const dir = tempDir(t)
      const root = join(dir, 'repo')
      mkdirSync(join(root, 'src'), { recursive: true })
      mkdirSync(join(dir, 'etc'))
      writeFileSync(join(dir, 'etc/passwd'), 'outside the checkout\n')
      writeFileSync(join(root, HANDLER), SOURCE)
      writeFileSync(join(root, '.env'), 'TOKEN=fixture\n')
      const git = (...args: string[]) =>
        execFileSync(
          'git',
          ['-C', root, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
          { stdio: 'ignore' },
        )
      git('init', '-q')
      git('add', '--force', '.')
      git('commit', '-qm', 'fixture')
      return { dir, root }
    }

    it('source-route sink: every spelling is one canonical path; every escape is refused', t => {
      const { dir, root } = checkout(t)
      const sink = new SourceRouteSink()
      t.after(() => sink.dispose())
      const routeLedger = new RunSurfaceAdapter({
        ledger: new RunSurfaceLedger(),
        target: 'http://app-a.test',
        counter: () => {},
        personas: [],
        onAnomaly: () => {},
      })
      const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
      sink.bind({ repoRoot: root, plane, routeLedger, spillRouteCoverage: () => {} })
      const canonical = { kind: 'verified', packet: { path: HANDLER, line: 2 } }
      for (const path of [HANDLER, ...PREFIXED])
        assert.deepEqual(sink.readAnchor(`${path}:2`), canonical, path)
      const row = (path: string) => sink.registerRoutes('w1', `POST /api/keys/rotate ${path}:2`)
      const first = row(HANDLER)
      assert.ok(first.kind === 'registered' && first.added === 1, JSON.stringify(first))
      for (const path of PREFIXED) {
        const again = row(path)
        assert.ok(again.kind === 'registered' && again.added === 0 && again.known === 1, path)
      }
      assert.equal(sink.areaOfRoute('POST /api/keys/rotate'), HANDLER)
      for (const path of ESCAPES) {
        const label = JSON.stringify(path)
        assert.equal(sink.readAnchor(`${path}:1`).kind, 'refused', label)
        assert.equal(row(path).kind, 'refused', label)
      }
    })

    it('span attestor: a spelling resolves to the canonical span or not at all; every escape is path_escape', async t => {
      const { dir, root } = checkout(t)
      const pin = await pinRepoIntake(root, join(dir, 'pins'), livePhase2Signal())
      assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
      t.after(() => releaseRepoIntake(pin))
      const cite = (path: string) => {
        const [check] = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, pin.repo, [
          { path, startLine: 2, endLine: 2 },
        ])
        assert.ok(check !== undefined)
        return check
      }
      const canonical = cite(HANDLER)
      assert.ok(canonical.kind === 'verified', JSON.stringify(canonical))
      assert.equal(canonical.span.path, HANDLER)
      for (const path of PREFIXED) {
        const check = cite(path)
        // The attestor may refuse a non-canonical spelling, but it never attests it under another path or text.
        if (check.kind === 'verified') assert.deepEqual(check.span, canonical.span, path)
        else assert.equal(check.reason, 'path_escape', path)
      }
      for (const path of ESCAPES) {
        const check = cite(path)
        assert.ok(check.kind === 'rejected', JSON.stringify(path))
        assert.equal(check.reason, 'path_escape', JSON.stringify(path))
      }
    })
  })

  // =====================================================================================================================
  // 5. Timestamped binary exports
  // =====================================================================================================================

  describe('5. ZIP / XLSX exports stamped per request', () => {
    const ACTOR_TITLE = 'Lunch menu'
    const csvZip = (title: string, generatedAt: string): Buffer =>
      zipOf([
        { name: 'records.csv', data: Buffer.from(`title,status\n${title},open\n`), deflate: true },
        {
          name: 'manifest.json',
          data: Buffer.from(JSON.stringify({ generatedAt })),
          deflate: true,
        },
      ])
    const FORMATS = {
      xlsx: (title: string, at: string) => workbookOf([title], at),
      zip: csvZip,
    } as const

    /** The recorded twin round with every export body rebuilt in `format`, stamped `stepSeconds` apart. */
    function stamped(twin: ExportTwin, format: keyof typeof FORMATS, stepSeconds: number) {
      const snapshot = exportTwinSnapshot(twin)
      const facts = snapshot.facts.map((f, i) => {
        if (f.path !== EXPORT_PATH) return f
        const foreign = f.actorPersona === 'owner' || (f.query?.['user'] && twin === 'vulnerable')
        const at = new Date(Date.UTC(2026, 0, 5, 10, 0, i * stepSeconds)).toISOString()
        const bytes = FORMATS[format](foreign ? OWNER_TITLE : ACTOR_TITLE, at)
        return {
          ...f,
          responseBody: bytes.toString('utf8'),
          responseBinary: { bodyBase64: bytes.toString('base64'), truncated: false },
        }
      })
      const probe = facts.find(f => f.exchangeId === snapshot.claims.probe)
      const baseline = facts.find(
        f => f.path === EXPORT_PATH && f.actorPersona === 'actor' && f !== probe,
      )
      assert.ok(probe !== undefined && baseline !== undefined)
      return { snapshot: { ...snapshot, facts }, probe, baseline }
    }

    for (const format of ['xlsx', 'zip'] as const) {
      // 0: one frozen clock; 1 / 3601: every body differs, within one minute or across hours.
      for (const step of [0, 1, 3601]) {
        it(`TP (${format}, ${step}s apart): the counterparty's record -> live_effect`, () => {
          const { snapshot, probe } = stamped('vulnerable', format, step)
          assert.equal(counterpartyWitnessOf(snapshot, probe), 'counterparty_written_value')
          assert.equal(thinWireEffectOf(snapshot, WIRE_ONLY).kind, 'live_effect')
        })
        it(`clean twin (${format}, ${step}s apart): the caller's own baseline -> refused`, () => {
          const { snapshot, probe, baseline } = stamped('clean', format, step)
          const same = probe.responseBinary?.bodyBase64 === baseline.responseBinary?.bodyBase64
          assert.equal(same, step === 0, 'only the clock tells the two bodies apart')
          assert.equal(counterpartyWitnessOf(snapshot, probe), null)
          const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
          assert.ok(settled.kind === 'refused', JSON.stringify(settled))
          assert.equal(settled.reason, 'wire_read_lacks_counterparty_data')
        })
      }
    }
  })
})
