/**
 * P44-S4 (rung 1, `<5s`, unmocked: 127.0.0.1 app -> real `RequestBroker` -> `recordWireExchange` -> `Store`):
 *   TWINS    an XLSX export stamped with the request's clock. The route that honours a foreign `?user=` is a Tier 2 live
 *            effect, with or without a host mint; the clean twin, which ignores it and serves the caller's own rows, is
 *            refused, whatever its timestamp does (0 FP);
 *   ARCHIVE  each stored export is the exact bytes the app sent: it parses as a ZIP, its digest is the row's, retention
 *            reclaims it, and a secret inside a workbook still keeps its bytes out of the store;
 *   WITNESS  near misses that must not count as another principal's data.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { responseBinaryCustodyOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { archiveMembers } from '../src/server/kernel/wire-archive-leaves.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { artifactShardFile } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  EXPORT_PATH,
  exportSnapshotOf,
  exportTwinSnapshot,
  OWNER_TITLE,
  workbookOf,
  type ExportTwin,
} from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const NO_WITNESS = 'wire_read_lacks_counterparty_data'
const settle = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

/** Records per session; `GET /api/report/export` stamps a new time on every answer. */
async function startApp(t: TestContext, twin: ExportTwin) {
  const titles = new Map<string, string[]>()
  const sent: Buffer[] = []
  const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const who = /^Bearer tok-(\w+)$/.exec(String(req.headers.authorization ?? ''))?.[1]
      if (who === undefined) return void res.writeHead(401).end()
      if (req.method === 'POST') {
        const { title } = JSON.parse(raw) as { title: string }
        titles.set(who, [...(titles.get(who) ?? []), title])
        return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"ok":true}')
      }
      const asked = new URL(req.url ?? '/', 'http://localhost').searchParams.get('user')
      const subject = twin === 'vulnerable' && asked !== null ? asked : who
      const generatedAt = new Date(Date.UTC(2026, 0, 5, 10, 0, sent.length)).toISOString()
      const bytes = workbookOf(titles.get(subject) ?? [], generatedAt)
      sent.push(bytes)
      res.writeHead(200, { 'content-type': 'application/octet-stream' }).end(bytes)
    })
  })
  return { origin, sent }
}

const persona = (origin: string, handle: string): ResolvedPersona => ({
  id: `p-${handle}`,
  handle,
  roleLabel: 'member',
  tenantRef: `tenant-${handle}`,
  originAllowlist: [origin],
  authKind: 'bearer',
  headerName: 'Authorization',
  secret: `tok-${handle}`,
  canaryMarkers: [],
})

/** Drive the round of one twin over the wire; every exchange is recorded in a real store. */
async function runRound(t: TestContext, twin: ExportTwin) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p44-s4-'))
  const store = new Store(dir)
  const { origin, sent } = await startApp(t, twin)
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transportConfig: { http2: false },
  })
  t.after(async () => {
    await broker.closeTransport()
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(store, { seeds: [origin] })
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'Export', 'Export')
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === origin,
    audit: () => undefined,
    personas: new Map(['actor', 'owner'].map(h => [h, persona(origin, h)])),
  }
  const facts: KisFact[] = []
  const send = async (who: string, pathAndQuery: string, json?: object): Promise<string> => {
    const res = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: json ? 'POST' : 'GET',
        pathAndQuery,
        personaHandle: who,
        headers: { 'Content-Type': 'application/json' },
        ...(json ? { body: JSON.stringify(json) } : {}),
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    const { id } = recordWireExchange(store, {
      run,
      assignmentId: worker.id,
      exchange: res,
      secrets: [],
    })
    const url = new URL(pathAndQuery, origin)
    const { binaryCustody } = responseBinaryCustodyOf(res)
    facts.push({
      exchangeId: id,
      seq: facts.length + 1,
      origin,
      method: res.method,
      path: url.pathname,
      query: Object.fromEntries(url.searchParams),
      requestHeaders: {},
      ...(json ? { requestBody: json } : {}),
      status: res.status,
      responseHeaders: res.respHeaders,
      responseBody: res.body,
      ...(binaryCustody ? { responseBinary: binaryCustody } : {}),
      actorPersona: who,
      actorTenant: `tenant-${who}`,
      actorRole: 'member',
      isAnonymous: false,
    })
    return id
  }
  await send('owner', '/api/records', { title: OWNER_TITLE })
  await send('actor', '/api/records', { title: 'Lunch menu' })
  const baseline = await send('actor', EXPORT_PATH)
  const probe = await send('actor', `${EXPORT_PATH}?user=owner`)
  return { store, dir, run, worker, sent, facts, baseline, probe }
}

describe('timestamped export twins over the wire', { concurrency: true }, () => {
  for (const twin of ['vulnerable', 'clean'] as const)
    test(`${twin}: Tier 2 routing, and a byte-exact archived workbook`, async t => {
      const { store, dir, run, sent, facts, baseline, probe } = await runRound(t, twin)
      const snapshot = exportSnapshotOf(facts, probe)
      const [own, asked] = [baseline, probe].map(id => facts.find(f => f.exchangeId === id)!)
      assert.notEqual(own!.responseBody, asked!.responseBody, 'the clock alone changes the body')
      assert.equal(settle(snapshot), twin === 'vulnerable' ? 'live_effect' : NO_WITNESS)

      // The same round whose owner row is a host mint.
      const minted: KernelInputSnapshotV1 = {
        ...snapshot,
        canaries: [
          {
            value: OWNER_TITLE,
            purpose: 'victim_seed',
            ownerPersona: 'owner',
            ownerTenant: 'tenant-owner',
            mintedInExchangeId: null,
            mintedSeq: null,
          },
        ],
      }
      const settled = thinWireEffectOf(minted, WIRE_ONLY)
      if (twin === 'clean') assert.equal(settle(minted), NO_WITNESS)
      else
        assert.ok(
          settled.kind === 'live_effect' &&
            settled.effect.kind === 'disclosure' &&
            settled.effect.bearing.kind === 'principal' &&
            settled.effect.bearing.mint === 'counterparty',
        )

      for (const [i, id] of [baseline, probe].entries()) {
        const row = store.getExchange(run.id, id)
        const bytes = store.readBlobBytes(row.bodyArtifactId!, run.id)
        assert.deepEqual(bytes, sent[i], 'the archive holds the bytes the app sent')
        assert.equal(row.bodySha256, createHash('sha256').update(bytes).digest('hex'))
        assert.equal(row.sealedBody.kind, 'complete', 'the sealed reader verifies a binary body')
        const members = archiveMembers(bytes, 'zip')
        assert.ok(members.kind === 'members')
        assert.deepEqual(members.opaqueMembers, [])
        const text = members.texts.map(m => m.text).join('\n')
        assert.equal(text.includes(OWNER_TITLE), twin === 'vulnerable' && id === probe)
      }

      const { bodyArtifactId } = store.getExchange(run.id, baseline)
      const file = artifactShardFile(dir, run.id, bodyArtifactId!, 'blobs')
      assert.ok(existsSync(file))
      store.pruneExchanges({ runId: run.id, keepLatest: 1 })
      assert.equal(existsSync(file), false, 'retention reclaims a binary blob')
      const kept = store.getExchange(run.id, probe)
      assert.deepEqual(store.readBlobBytes(kept.bodyArtifactId!, run.id), sent[1])
    })

  test('a run secret inside a workbook member keeps the raw bytes out of the store', async t => {
    const { store, run, worker } = await runRound(t, 'clean')
    const secret = 'run-scoped-secret-value-2e8b55'
    const bytes = workbookOf([secret], '2026-01-05T10:00:00Z')
    const { id } = recordWireExchange(store, {
      run,
      assignmentId: worker.id,
      exchange: {
        origin: 'http://app-a.test',
        method: 'GET',
        pathAndQuery: EXPORT_PATH,
        status: 200,
        body: bytes.toString('utf8'),
        bodyTruncated: false,
        rawResponseBodyBase64: bytes.toString('base64'),
      },
      secrets: [{ value: secret, placeholder: '[run-secret]' }],
    })
    const row = store.getExchange(run.id, id)
    const stored = store.readBlobBytes(row.bodyArtifactId!, run.id)
    assert.notDeepEqual(stored, bytes)
    assert.equal(archiveMembers(stored, 'zip').kind === 'members', false)
  })
})

describe('what is no counterparty witness', () => {
  const vulnerable = exportTwinSnapshot('vulnerable')
  const withFacts = (edit: (f: KisFact) => KisFact | null): KernelInputSnapshotV1 => ({
    ...vulnerable,
    facts: vulnerable.facts.flatMap(f => edit(f) ?? []),
  })

  test('the recorded pair itself settles both ways', () => {
    assert.equal(settle(vulnerable), 'live_effect')
    // The owner's own export shares the clean probe's timestamp, which the actor's earlier baseline lacks.
    assert.equal(settle(exportTwinSnapshot('clean')), NO_WITNESS)
  })

  const refused: ReadonlyArray<readonly [string, KernelInputSnapshotV1]> = [
    ['no actor baseline', withFacts(f => (f.exchangeId === 'x3' ? null : f))],
    [
      'a baseline read before the value was written',
      withFacts(f => (f.exchangeId === 'x3' ? { ...f, seq: 0 } : f)),
    ],
    [
      'a baseline that cannot be read whole',
      withFacts(f =>
        f.exchangeId === 'x3' ? { ...f, responseHeaders: { 'x-kovo-truncated': '1' } } : f,
      ),
    ],
    [
      'a value the actor wrote itself',
      withFacts(f => (f.exchangeId === 'x2' ? { ...f, requestBody: { title: OWNER_TITLE } } : f)),
    ],
    [
      'a value the probe sent',
      withFacts(f =>
        f.exchangeId === 'x5' ? { ...f, query: { ...f.query, title: OWNER_TITLE } } : f,
      ),
    ],
    [
      'an owner write that failed',
      withFacts(f => (f.exchangeId === 'x1' ? { ...f, status: 422 } : f)),
    ],
  ]
  for (const [name, snapshot] of refused)
    test(name, () => assert.equal(settle(snapshot), NO_WITNESS))

  test('two equal empty exports behind an ignored selector', () => {
    const empty = workbookOf([], '2026-01-05T10:00:00Z')
    const read = (exchangeId: string, who: string, query: Record<string, string>): KisFact => ({
      ...vulnerable.facts.find(f => f.exchangeId === 'x5')!,
      exchangeId,
      query,
      actorPersona: who,
      actorTenant: `tenant-${who}`,
      responseBody: empty.toString('utf8'),
      responseBinary: { bodyBase64: empty.toString('base64'), truncated: false },
    })
    const asked = { user: 'owner' }
    const pair = [read('o', 'owner', asked), read('p', 'actor', asked)]
    assert.equal(settle(exportSnapshotOf(pair, 'p')), NO_WITNESS)
    assert.equal(settle(exportSnapshotOf([read('b', 'actor', {}), ...pair], 'p')), NO_WITNESS)
  })
})
