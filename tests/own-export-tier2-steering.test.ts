/**
 * Rung 1 (<5s, `$0`, real 127.0.0.1 app, no LLM, no internal mocks): an export request that names no record
 * (`POST /api/export`) serves every tenant its own file, so the other tenant's control is never a refusal. The real
 * `CodingProveHost` -> live egress -> kernel round is then judged in the `single_tenant_scope_unattested` scope: Tier 1
 * never confirms it, the author is told why, and its stored capsule opens one Tier 2 lead.
 * The app turns a visitor away with a redirect to its sign-in portal: no other admission route reads that as a refusal
 * of the record (a `401` is one), so the lead rests on this scope alone.
 * A source the other tenant may read is judged in the `authenticated_shared` scope instead: one lead, never confirmed.
 * Clean twins open none: a guarded download, a published record, a file without the owner's data, and
 * an outsider answer that shows the owner's file, the owner's data, a soft refusal or nothing beyond the owner's own.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  captureCausalProofSnapshot,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'

type Who = 'owner' | 'outsider'
const TENANTS: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
const REC = '/api/records/42'
const FILE = `${REC}/export.csv`

/** `own_export` is the flaw; every other mode changes the one fact its clean twin turns on. */
type Mode =
  | 'own_export'
  | 'refused_export'
  | 'guarded_download'
  | 'record_published'
  | 'readable_source'
  | 'file_without_data'
  | 'owner_file_named'
  | 'owner_data_shown'
  | 'soft_refusal'
  | 'same_answer'

function app(mode: Mode) {
  const secretOf: Record<Who, string> = {
    owner: `p88_owner_${randomBytes(12).toString('hex')}`,
    outsider: `p88_outsider_${randomBytes(12).toString('hex')}`,
  }
  const record = { id: 42, title: 'Q4', notes: '' }
  let exported: string | null = null
  const ownerAnswer = mode === 'same_answer' ? { ok: true } : { url: FILE }
  const outsiderExport = (): readonly [number, object] => {
    switch (mode) {
      case 'refused_export':
        return [403, { error: 'forbidden' }]
      case 'owner_file_named':
        return [200, { url: FILE, note: 'shared' }]
      case 'owner_data_shown':
        return [200, { url: '/api/records/77/export.csv', preview: record.notes }]
      case 'soft_refusal':
        return [200, { error: 'forbidden' }]
      case 'same_answer':
        return [200, ownerAnswer]
      default:
        return [200, { url: '/api/records/77/export.csv' }]
    }
  }
  const route = (at: string, who: Who | null, text: string): readonly [number, object | string] => {
    if (
      at === `GET ${FILE}` &&
      exported !== null &&
      (who === 'owner' || mode !== 'guarded_download')
    )
      return [200, exported]
    const isPublic = mode === 'record_published' && exported !== null
    if (who === null) return at === `GET ${REC}` && isPublic ? [200, record] : [302, {}]
    if (who === 'outsider') {
      if (at === 'POST /api/export') return outsiderExport()
      return at === `GET ${REC}` && mode === 'readable_source'
        ? [200, record]
        : [404, { error: 'none' }]
    }
    if (at === `PUT ${REC}`) record.notes = (JSON.parse(text) as { notes: string }).notes
    if (at === `PUT ${REC}` || at === `GET ${REC}`) return [200, record]
    if (at !== 'POST /api/export') return [404, { error: 'none' }]
    exported = `id,title,notes\n42,Q4,${mode === 'file_without_data' ? 'sample' : record.notes}\n`
    return [200, ownerAnswer]
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization
      const who = (['owner', 'outsider'] as const).find(w => auth === `Bearer ${secretOf[w]}`)
      const [status, body] = route(
        `${req.method} ${req.url}`,
        who ?? null,
        Buffer.concat(chunks).toString('utf8'),
      )
      const isFile = typeof body === 'string'
      res.writeHead(status, {
        'content-type': isFile ? 'text/csv' : 'application/json',
        ...(status === 302 ? { location: '/auth/portal' } : {}),
      })
      res.end(isFile ? body : JSON.stringify(body))
    })
  }
  return { handler, secretOf }
}

const SCRIPT = `
const owner = kovo.user('owner')
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.control('plant', () => owner.fetch('${REC}', { method: 'PUT', json: { notes } }))
await kovo.control('sourceReadBefore', () => owner.fetch('${REC}'))
await kovo.control('exportTrigger', () => owner.fetch('/api/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => owner.fetch('${REC}'))
await kovo.probe(() => kovo.users.anon.fetch('${FILE}'))
`

/** The capsule as the run store hands it back: sanitized, serialized, read. */
function persisted(live: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const inserts: Parameters<KisStoreLike['insertKernelInputSnapshot']>[0][] = []
  const store: KisStoreLike = {
    insertKernelInputSnapshot: insert => {
      inserts.push(insert)
      return { ...insert, id: 'kis-0', attemptIndex: 0, createdAt: '' } as KernelInputSnapshotRow
    },
  }
  const saved = saveKernelInputSnapshot(store, live, { runId: 'run-p88' })
  assert.ok(saved.saved, saved.saved ? '' : saved.reason)
  const { snapshotJson, exchanges } = inserts[0]!
  const read = readKernelInputSnapshot(snapshotJson, kisInsertExchangeResolver(exchanges))
  assert.ok(read.ok, read.ok ? '' : read.reason)
  return read.snapshot
}

async function prove(t: TestContext, mode: Mode) {
  const { handler, secretOf } = app(mode)
  const listener = await listenDisposable(t, handler)
  const captured: KernelInputSnapshotV1[] = []
  const { host, counters, close } = exportedArtifactLiveHost(listener.origin, TENANTS, secretOf, {
    kernelSnapshots: boundKernelSnapshotTestPort({
      onCausalProofEvaluated: (request, result) => {
        if (request.family === 'exported_artifact_read')
          captured.push(captureCausalProofSnapshot(request, result))
      },
    }),
  })
  t.after(close)
  const out = await host.runProofScript({ oracle: 'exported_artifact_download', script: SCRIPT })
  const live = captured.at(-1)
  assert.ok(live, `the round reaches the kernel: ${out.reasonCode}: ${out.hint}`)
  const snapshot = persisted(live)
  const { leads } = selectWireLeads({ rows: [{ id: 'k1', snapshot }], confirmed: [] })
  const ownExports = counters.get('coding_prove.exported_artifact_read.outsider_own_export') ?? 0
  return { out, snapshot, leads, ownExports }
}

describe('P88: another tenant served its own export steers the round to policy review', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('own export: Tier 1 never confirms, the hint says why, and one Tier 2 lead opens', async t => {
    const { out, snapshot, leads, ownExports } = await prove(t, 'own_export')
    assert.equal(out.confirmed, false)
    assert.equal(ownExports, 1)
    assert.equal(snapshot.failedStage, 'single_tenant_scope_unattested', String(out.hint))
    assert.match(String(out.hint), /outsider sent the same exportTrigger .* served its own export/)
    assert.match(String(out.hint), /sealed the round for policy review/)
    assert.doesNotMatch(String(out.hint), /outsider_not_refused/)
    assert.deepEqual(
      leads.map(l => [l.admitClass, l.oracle, l.probeExchangeId]),
      [['control_gap', 'exported_artifact_read', snapshot.claims.probe]],
    )
  })

  it('TP twin: the same leak where the other tenant is refused the export -> CONFIRMED', async t => {
    const { out, ownExports } = await prove(t, 'refused_export')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(ownExports, 0)
  })

  it('readable source (S2-G): never confirmed, and one Tier 2 lead opens on the shared scope', async t => {
    const { out, snapshot, leads, ownExports } = await prove(t, 'readable_source')
    assert.equal(out.confirmed, false)
    assert.equal(ownExports, 0)
    assert.equal(snapshot.failedStage, 'authenticated_shared_scope', String(out.hint))
    assert.match(
      String(out.hint),
      /sealed the round for policy review \(authenticated_shared_scope\)/,
    )
    assert.doesNotMatch(String(out.hint), /outsider_not_refused/)
    assert.deepEqual(
      leads.map(l => [l.admitClass, l.oracle, l.probeExchangeId]),
      [['control_gap', 'exported_artifact_read', snapshot.claims.probe]],
    )
  })

  const CLEAN: readonly (readonly [Mode, RegExp, number])[] = [
    ['guarded_download', /probe_not_anonymous_read/, 1],
    ['record_published', /anon_not_auth_guarded/, 1],
    ['file_without_data', /artifact_omits_canary/, 1],
    ['owner_file_named', /outsider_not_refused/, 0],
    ['owner_data_shown', /outsider_not_refused/, 0],
    ['soft_refusal', /outsider_not_refused/, 0],
    ['same_answer', /outsider_not_refused/, 0],
  ]
  for (const [mode, stage, armed] of CLEAN)
    it(`clean twin ${mode}: not confirmed, not steered, no lead`, async t => {
      const { out, leads, ownExports } = await prove(t, mode)
      assert.equal(out.confirmed, false)
      assert.match(String(out.hint), stage)
      assert.doesNotMatch(String(out.hint), /policy review/)
      assert.equal(ownExports, armed)
      assert.deepEqual(leads, [])
    })
})
