/**
 * P74-3 Rung 1 (<5s, `$0`, real 127.0.0.1 app, no LLM, no internal mocks): the broker's binary custody rides the one
 * `kernelWireCoreOf`, so a ZIP or spreadsheet body reaches every kernel view as bytes. Synthetic `app-a` serves record
 * exports as deflated archives. Another tenant downloads its own export before the plant, then the owner's export is
 * downloaded credential-free:
 *   - the earlier archive does not hold the canary -> CONFIRMED (without its bytes the kernel must assume it does);
 *   - clean twin: the earlier archive already holds the canary -> `canary_seen_before_plant`.
 * Both rounds run the real `CodingProveHost` -> broker -> `roundFactExchanges` -> `exported_artifact_read` path, and the
 * captured kernel request is persisted, read back and replayed.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { strictArchiveSurfaces } from '../src/server/kernel/wire-archive-leaves.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import { witnessedExchangeError } from '../src/server/kernel/evidence-view/seal.ts'
import {
  kernelBodySourceOf,
  kernelWireCoreOf,
  queryRecordOf,
  toOutcomeOracleExchange,
  toRbacExchange,
  toTenancyExchange,
} from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { sealRoundExchange } from '../src/server/verify/coding-prove/support/seal-round-exchange.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureCausalProofSnapshot,
  kisFactOf,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { boundKernelSnapshotTestPort, testProveHostCore } from './helpers/prove-host-test-ports.ts'

type Who = 'owner' | 'outsider'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
type ExportRequest = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>

type Container = 'zip' | 'xlsx'
const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
const member = (name: string, text: string) => ({ name, data: Buffer.from(text), deflate: true })
/** One export of `notes`, deflated, so its bytes are no text the broker could record. */
function archiveOf(kind: Container, notes: string): Buffer {
  switch (kind) {
    case 'zip':
      return zipOf([member('export.csv', `id,title,notes\n1,Quarterly,${notes}\n`)])
    case 'xlsx':
      return zipOf([
        member('[Content_Types].xml', `${XML}<Types><Default Extension="xml"/></Types>`),
        member('xl/sharedStrings.xml', `${XML}<sst count="1"><si><t>${notes}</t></si></sst>`),
      ])
  }
}
const reversed = (s: string): string => [...s].reverse().join('')

/** `x-label` names the outsider's record in reverse, so its archive can hold the canary no earlier request spelled. */
function app(kind: Container) {
  const secretOf: Record<Who, string> = {
    owner: `p743_owner_${randomBytes(12).toString('hex')}`,
    outsider: `p743_outsider_${randomBytes(12).toString('hex')}`,
  }
  const record = { id: 42, title: 'Q4', notes: '' }
  let exported: Buffer | null = null
  const send = (res: ServerResponse, status: number, body: object | Buffer): void => {
    const bytes = Buffer.isBuffer(body)
    res.writeHead(status, {
      'content-type': bytes ? 'application/octet-stream' : 'application/json',
    })
    res.end(bytes ? body : JSON.stringify(body))
  }
  const route = (req: IncomingMessage, res: ServerResponse, text: string): void => {
    const at = `${req.method} ${req.url}`
    const auth = req.headers.authorization
    if (at === 'GET /api/records/42/export.bin' && exported) return send(res, 200, exported)
    if (auth === `Bearer ${secretOf.outsider}`) {
      if (at === 'POST /api/records/77/export')
        return send(res, 200, { url: '/api/records/77/export.bin' })
      const label = reversed(String(req.headers['x-label'] ?? ''))
      if (at === 'GET /api/records/77/export.bin') return send(res, 200, archiveOf(kind, label))
      return send(res, 404, { error: 'none' })
    }
    if (auth !== `Bearer ${secretOf.owner}`) return send(res, 401, { error: 'login' })
    if (at === 'PUT /api/records/42') record.notes = (JSON.parse(text) as { notes: string }).notes
    if (at === 'PUT /api/records/42' || at === 'GET /api/records/42') return send(res, 200, record)
    if (at !== 'POST /api/records/42/export') return send(res, 404, { error: 'none' })
    exported = archiveOf(kind, record.notes)
    send(res, 200, { url: '/api/records/42/export.bin' })
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => route(req, res, Buffer.concat(chunks).toString('utf8')))
  }
  return { handler, secretOf }
}

/** The round; `label` is the expression whose reverse the outsider's own earlier archive holds. */
const script = (label: string): string => `
const canary = kovo.mint('mutationCanary', { format: 'slug' })
const outsider = kovo.user('outsider')
await outsider.fetch('/api/records/77/export', { method: 'POST' })
await outsider.fetch('/api/records/77/export.bin', { headers: { 'x-label': ${label} } })
const rec = '/api/records/42'
const owner = kovo.user('owner')
await kovo.control('plant', () => owner.fetch(rec, { method: 'PUT', json: { notes: canary } }))
await kovo.control('sourceReadBefore', () => owner.fetch(rec))
const ex = await kovo.control('exportTrigger', () => owner.fetch(rec + '/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => owner.fetch(rec))
const file = (await ex.json()).url
await kovo.probe(() => kovo.users.anon.fetch(file))
`
const CLEAN = script("'elpmas'")
const ALREADY_HELD = script("[...String(canary)].reverse().join('')")

async function prove(t: TestContext, kind: Container, source: string) {
  const { handler, secretOf } = app(kind)
  const listener = await listenDisposable(t, handler)
  const snapshots: KernelInputSnapshotV1[] = []
  const requests: ExportRequest[] = []
  const { host, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf, {
    kernelSnapshots: boundKernelSnapshotTestPort({
      onCausalProofEvaluated: (request, result) => {
        if (request.family !== 'exported_artifact_read') return
        requests.push(request)
        snapshots.push(captureCausalProofSnapshot(request, result))
      },
    }),
  })
  t.after(close)
  const out = await host.runProofScript({ oracle: 'exported_artifact_download', script: source })
  const [request, live] = [requests.at(-1), snapshots.at(-1)]
  assert.ok(request && live, `the round reaches the kernel: ${out.reasonCode}: ${out.hint}`)
  return { out, request, live }
}

/** The capsule as the store hands it back: sanitized, serialized, read. */
function persisted(live: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const inserts: Parameters<KisStoreLike['insertKernelInputSnapshot']>[0][] = []
  const store: KisStoreLike = {
    insertKernelInputSnapshot: insert => {
      inserts.push(insert)
      return { ...insert, id: 'kis-0', attemptIndex: 0, createdAt: '' } as KernelInputSnapshotRow
    },
  }
  const saved = saveKernelInputSnapshot(store, live, { runId: 'run-p74-3' })
  assert.ok(saved.saved, saved.saved ? '' : saved.reason)
  const [insert] = inserts
  const read = readKernelInputSnapshot(
    insert!.snapshotJson,
    kisInsertExchangeResolver(insert!.exchanges),
  )
  assert.ok(read.ok, read.ok ? '' : read.reason)
  return read.snapshot
}

/** The custody of the round's two archive downloads (the outsider's before the plant, then the probe). */
function archivesOf(ledger: ExportRequest['ledger'], probe: string) {
  const early = ledger.find(r => r.pathAndQuery === '/api/records/77/export.bin')
  const late = ledger.find(r => r.exchangeId === probe)
  assert.ok(early && late && early.seq < late.seq)
  return [early.responseBinary, late.responseBinary]
}

describe('P74-3 binary custody through roundFactExchanges -> exported_artifact_read', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  for (const kind of ['zip', 'xlsx'] as const) {
    it(`${kind}: a clean archive before the plant -> CONFIRMED, live and replayed`, async t => {
      const { out, request, live } = await prove(t, kind, CLEAN)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
      const [early, late] = archivesOf(request.ledger, request.probe)
      assert.deepEqual(early, {
        bodyBase64: archiveOf(kind, 'sample').toString('base64'),
        truncated: false,
      })
      assert.ok(late && !late.truncated && late.bodyBase64.length > 0)
      const stored = persisted(live)
      assert.ok(stored.causal?.family === 'exported_artifact_read')
      assert.deepEqual(archivesOf(stored.causal.ledger, stored.causal.probe), [early, late])
      assert.equal(evaluateSnapshot(stored)?.confirmed, true)
    })

    it(`${kind}: clean twin, the earlier archive already holds the canary -> rejected`, async t => {
      const { out, request, live } = await prove(t, kind, ALREADY_HELD)
      assert.equal(out.confirmed, false)
      assert.match(JSON.stringify(out), /canary_seen_before_plant/)
      // The bytes were judged: the reject is the archive's content, not missing custody.
      const [early] = archivesOf(request.ledger, request.probe)
      assert.equal(early?.truncated, false)
      const read = strictArchiveSurfaces(Buffer.from(early.bodyBase64, 'base64'), 'zip')
      assert.ok(read.kind === 'surfaces')
      assert.ok(read.surfaces.some(s => s.includes(request.canary.value)))
      assert.equal(evaluateSnapshot(persisted(live))?.confirmed, false)
    })
  }
})

describe('P74-3 one binary custody plane in every kernel view', () => {
  const url = new URL('http://app-a.test/export.bin')
  const recorded = (over: Partial<RecordedProveExchange> = {}): RecordedProveExchange => ({
    exchangeId: 'x1',
    seq: 1,
    origin: url.origin,
    method: 'GET',
    path: url.pathname,
    pathAndQuery: url.pathname,
    query: queryRecordOf(url),
    rawRequestUrl: url.href,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: 'PK\ufffd',
    responseJson: undefined,
    actorPersona: 'alice',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: 'fp-a',
    usedHandles: [],
    ...over,
  })
  const binaryCustody = { bodyBase64: archiveOf('zip', 'x').toString('base64'), truncated: true }
  const fact = {
    requestHeaders: {},
    responseHeaders: {},
    rawRequestBody: null,
    rawResponseBody: 'PK\ufffd',
  } as unknown as Parameters<typeof kernelBodySourceOf>[0]
  const viewsOf = (ex: RecordedProveExchange): Readonly<Record<string, object>> => ({
    masked: kernelWireCoreOf(ex, kernelBodySourceOf(undefined)),
    raw: kernelWireCoreOf(ex, kernelBodySourceOf(fact)),
    outcome: toOutcomeOracleExchange(ex),
    rbac: toRbacExchange(ex),
    tenancy: toTenancyExchange(ex, { kind: 'unattested' }),
    rbacFact: kisFactOf(toRbacExchange(ex)),
    tenancyFact: kisFactOf(toTenancyExchange(ex, { kind: 'unattested' })),
  })

  it('carries the bytes and their cut flag verbatim, and names no plane for a text body', () => {
    for (const [name, view] of Object.entries(viewsOf(recorded({ binaryCustody }))))
      assert.deepEqual(Reflect.get(view, 'responseBinary'), binaryCustody, name)
    for (const [name, view] of Object.entries(viewsOf(recorded())))
      assert.equal('responseBinary' in view, false, name)
  })

  it('a witnessed seal spells the same custody in its own fields and stays sealed', () => {
    const state = { hostClock: newRoundOrderClock() } as RoundState
    const sealed = sealRoundExchange(testProveHostCore(), state, recorded({ binaryCustody }))
    assert.equal(sealed.responseBodyBase64, binaryCustody.bodyBase64)
    assert.equal(sealed.responseBodyTruncated, true)
    assert.equal('responseBinary' in sealed, false)
    assert.equal(witnessedExchangeError(sealed, 'exchange'), null)
  })
})
