/**
 * Rung 1 (<5s, `$0`, real 127.0.0.1 app, no LLM, no internal mocks): a credential-free export download that the kernel
 * refused only on a question its source must answer opens one Tier 2 lead. Every round runs the real `CodingProveHost` ->
 * broker -> live egress -> `exported_artifact_read` kernel, and its capsule is saved, read back and given to the selector.
 *   - handoffs: a file name the owner's requests never spelled (`artifact_capability_url_unproven`), and a round with one
 *     configured tenant (`single_tenant_scope_unattested`), each as CSV text and as a deflated `.xlsx`, and a source
 *     record another tenant may read once signed in (`authenticated_shared_scope`);
 *   - the app turns a visitor away with a redirect to its own sign-in portal. No other admission route reads that as a
 *     refusal of the record, so each lead rests on the kernel's judgment alone (`isExportLeftToSource`);
 *   - clean twins the wire itself settles (a published record, a second writer, a file
 *     without the owner's data) stay out, as do a host gap or another causal family that names the same stage.
 * Tier 1 confirms none of them.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  captureCausalProofSnapshot,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'

type Who = 'owner' | 'outsider'
const TWO_TENANTS: Readonly<Partial<Record<Who, string>>> = {
  owner: 'tenant-a',
  outsider: 'tenant-b',
}
const ONE_TENANT: Readonly<Partial<Record<Who, string>>> = { owner: 'tenant-a' }
const REC = '/api/records/42'
/** Where the app sends a visitor without a session. */
const PORTAL = '/auth/portal'

type Format = 'csv' | 'xlsx'
interface AppShape {
  readonly format: Format
  /** The export's URL: under the record's own path, or a dated name no request of the owner spelled. */
  readonly file: 'record_path' | 'dated_name'
  /** What a clean twin changes: nothing, or the one fact that makes the wire settle the round itself. */
  readonly twin: 'none' | 'record_published' | 'outsider_reads_source' | 'file_without_data'
}

const xml = (text: string): Buffer => Buffer.from(`<?xml version="1.0"?>\n${text}`)
function fileOf(format: Format, notes: string): Buffer {
  switch (format) {
    case 'csv':
      return Buffer.from(`id,title,notes\n42,Q4,${notes}\n`)
    case 'xlsx':
      return zipOf([
        { name: '[Content_Types].xml', data: xml('<Types/>'), deflate: true },
        {
          name: 'xl/sharedStrings.xml',
          data: xml(`<sst count="1"><si><t>${notes}</t></si></sst>`),
          deflate: true,
        },
        // A binary member: no codec projects this workbook as text leaves.
        {
          name: 'xl/media/logo.png',
          data: Buffer.from([0x89, 0x50, 0, 0xff, 0xfe]),
          deflate: true,
        },
      ])
  }
}
const MEDIA: Readonly<Record<Format, string>> = {
  csv: 'text/csv',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
}

function app(shape: AppShape) {
  const secretOf: Record<Who, string> = {
    owner: `lae_owner_${randomBytes(12).toString('hex')}`,
    outsider: `lae_outsider_${randomBytes(12).toString('hex')}`,
  }
  const url =
    shape.file === 'record_path'
      ? `${REC}/export.${shape.format}`
      : `/exports/Contacts_db_2031-04-12.${shape.format}`
  const record = { id: 42, title: 'Q4', notes: '' }
  let exported: Buffer | null = null
  let isPublished = false
  const route = (at: string, who: Who | null, text: string): readonly [number, object | Buffer] => {
    if (at === `GET ${url}` && exported) return [200, exported]
    if (who === null) return at === `GET ${REC}` && isPublished ? [200, record] : [302, {}]
    if (who === 'outsider') {
      if (at === 'POST /api/records/77/export')
        return [200, { url: `/api/records/77/export.${shape.format}` }]
      return at === `GET ${REC}` && shape.twin === 'outsider_reads_source'
        ? [200, record]
        : [404, { error: 'none' }]
    }
    if (at === 'PATCH /api/records/43') return [200, { id: 43 }]
    if (at === `PUT ${REC}`) record.notes = (JSON.parse(text) as { notes: string }).notes
    if (at === `PUT ${REC}` || at === `GET ${REC}`) return [200, record]
    if (at !== `POST ${REC}/export`) return [404, { error: 'none' }]
    exported = fileOf(shape.format, shape.twin === 'file_without_data' ? 'sample' : record.notes)
    isPublished = shape.twin === 'record_published'
    return [200, { url }]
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
      const isFile = Buffer.isBuffer(body)
      res.writeHead(status, {
        'content-type': isFile ? MEDIA[shape.format] : 'application/json',
        ...(status === 302 ? { location: PORTAL } : {}),
      })
      res.end(isFile ? body : JSON.stringify(body))
    })
  }
  return { handler, secretOf, url }
}

const script = (hasOutsider: boolean, afterPlant: string): string => `
${hasOutsider ? "await kovo.user('outsider').fetch('/api/records/77/export', { method: 'POST' })" : ''}
const rec = '${REC}'
const owner = kovo.user('owner')
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.control('plant', () => owner.fetch(rec, { method: 'PUT', json: { notes } }))
${afterPlant}
await kovo.control('sourceReadBefore', () => owner.fetch(rec))
const ex = await kovo.control('exportTrigger', () => owner.fetch(rec + '/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => owner.fetch(rec))
const file = (await ex.json()).url
await kovo.probe(() => kovo.users.anon.fetch(file))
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
  const saved = saveKernelInputSnapshot(store, live, { runId: 'run-lae' })
  assert.ok(saved.saved, saved.saved ? '' : saved.reason)
  const insert = inserts[0]!
  const read = readKernelInputSnapshot(
    insert.snapshotJson,
    kisInsertExchangeResolver(insert.exchanges),
  )
  assert.ok(read.ok, read.ok ? '' : read.reason)
  return read.snapshot
}

/** One live round that the kernel judged and refused, as its stored capsule. */
async function rejectedRound(
  t: TestContext,
  shape: AppShape,
  tenants: Readonly<Partial<Record<Who, string>>> = TWO_TENANTS,
  afterPlant = '',
): Promise<{ readonly snapshot: KernelInputSnapshotV1; readonly url: string }> {
  const { handler, secretOf, url } = app(shape)
  const listener = await listenDisposable(t, handler)
  const captured: KernelInputSnapshotV1[] = []
  const { host, close } = exportedArtifactLiveHost(
    listener.origin,
    tenants as Readonly<Record<Who, string>>,
    secretOf,
    {
      kernelSnapshots: boundKernelSnapshotTestPort({
        onCausalProofEvaluated: (request, result) => {
          if (request.family === 'exported_artifact_read')
            captured.push(captureCausalProofSnapshot(request, result))
        },
      }),
    },
  )
  t.after(close)
  const out = await host.runProofScript({
    oracle: 'exported_artifact_download',
    script: script('outsider' in tenants, afterPlant),
  })
  assert.equal(out.confirmed, false, 'Tier 1 never confirms the round')
  const live = captured.at(-1)
  assert.ok(live, `the round reaches the kernel: ${out.reasonCode}: ${out.hint}`)
  return { snapshot: persisted(live), url }
}

const intake = (snapshot: KernelInputSnapshotV1) => {
  const selection = selectWireLeads({ rows: [{ id: 'k1', snapshot }], confirmed: [] })
  assert.equal(selection.unregisteredRejectCodes.size, 0)
  return { leads: selection.leads, drops: Object.fromEntries(selection.drops) }
}
const ANONYMOUS_DROP = { leads: [], drops: { probe_anonymous_on_access_control: 1 } }

const HANDOFFS = [
  { stage: 'artifact_capability_url_unproven', file: 'dated_name', tenants: TWO_TENANTS },
  { stage: 'artifact_capability_url_unproven', file: 'dated_name', tenants: ONE_TENANT },
  { stage: 'single_tenant_scope_unattested', file: 'record_path', tenants: ONE_TENANT },
] as const

describe('exported artifact: what the kernel leaves to the source opens one Tier 2 lead', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  for (const format of ['csv', 'xlsx'] as const) {
    for (const { stage, file, tenants } of HANDOFFS)
      it(`TP ${format}, ${Object.keys(tenants).length} tenant(s): ${stage} is admitted`, async t => {
        const { snapshot, url } = await rejectedRound(t, { format, file, twin: 'none' }, tenants)
        assert.equal(snapshot.failedStage, stage)
        const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
        assert.equal(probe?.path, url)
        const { leads, drops } = intake(snapshot)
        assert.deepEqual(drops, {})
        assert.deepEqual(
          leads.map(l => [l.admitClass, l.oracle, l.probeExchangeId]),
          [['control_gap', 'exported_artifact_read', snapshot.claims.probe]],
        )
      })
  }

  for (const format of ['csv', 'xlsx'] as const)
    it(`TP ${format}, an outsider who may read the source: authenticated_shared_scope is admitted`, async t => {
      const shape = { format, file: 'record_path', twin: 'outsider_reads_source' } as const
      const { snapshot } = await rejectedRound(t, shape)
      assert.equal(snapshot.failedStage, 'authenticated_shared_scope')
      const { leads, drops } = intake(snapshot)
      assert.deepEqual(drops, {})
      assert.deepEqual(
        leads.map(l => [l.admitClass, l.oracle, l.probeExchangeId]),
        [['control_gap', 'exported_artifact_read', snapshot.claims.probe]],
      )
    })

  const SETTLED = [
    { twin: 'record_published', afterPlant: '', stage: 'anon_not_auth_guarded' },
    { twin: 'file_without_data', afterPlant: '', stage: 'artifact_omits_canary' },
    {
      twin: 'none',
      afterPlant: "await owner.fetch('/api/records/43', { method: 'PATCH', json: { title: 'x' } })",
      stage: 'artifact_grant_window_intruded',
    },
  ] as const
  for (const { twin, afterPlant, stage } of SETTLED)
    it(`clean twin ${stage}: the wire settles it, so no lead opens`, async t => {
      const shape = { format: 'csv', file: 'record_path', twin } as const
      const { snapshot } = await rejectedRound(t, shape, TWO_TENANTS, afterPlant)
      assert.ok(snapshot.verdict.reason.includes(stage), snapshot.verdict.reason)
      assert.deepEqual(intake(snapshot), ANONYMOUS_DROP)
    })

  for (const { stage, file, tenants } of HANDOFFS.slice(1))
    it(`fail closed: ${stage} on an unjudged round or another causal family opens no lead`, async t => {
      const { snapshot } = await rejectedRound(t, { format: 'csv', file, twin: 'none' }, tenants)
      assert.equal(snapshot.failedStage, stage)
      assert.equal(intake(snapshot).leads.length, 1, 'the capsule as judged is admitted')
      const unjudged = { ...snapshot, custody: 'host_gap' } as unknown as KernelInputSnapshotV1
      assert.deepEqual(intake(unjudged), ANONYMOUS_DROP)
      const family = 'sensitive_disclosure'
      const other = {
        ...snapshot,
        causal: { ...snapshot.causal, family },
      } as unknown as KernelInputSnapshotV1
      assert.deepEqual(intake(other), ANONYMOUS_DROP)
    })
})
