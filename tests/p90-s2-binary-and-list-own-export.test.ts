/**
 * Rung 1 (<5s, `$0`, real 127.0.0.1 app, no LLM, no internal mocks): an export request that names no record answers every
 * tenant with an archive of its own, and the source read is a list each tenant is served its own `200` of. The real
 * `CodingProveHost` -> broker -> live egress -> kernel round is judged in the `single_tenant_scope_unattested` scope (one
 * policy-review lead, never a Tier 1 finding) only when every byte of the other tenant's answers was read and shows
 * neither the owner's data nor the owner's file. An archive that cannot be read whole is `outsider_export_unreadable`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import {
  captureCausalProofSnapshot,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { tarOf, zipOf } from './fixtures/archive-fixtures.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'

type Who = 'owner' | 'outsider'
const TENANTS: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
const REC = '/api/records/42'
const LIST = '/api/records'
const FILE = `${REC}/export.zip`
const COUNTER = 'coding_prove.exported_artifact_read'

interface Answer {
  readonly status: number
  readonly body: object | Buffer
  readonly headers?: Readonly<Record<string, string>>
}
const ok = (body: object | Buffer, headers: Readonly<Record<string, string>> = {}): Answer => ({
  status: 200,
  body,
  headers,
})
const zip = (...members: readonly (readonly [string, string | Buffer])[]): Buffer =>
  zipOf(members.map(([name, data]) => ({ name, data: Buffer.from(data), deflate: true })))
/** The owner's answer to its export: a receipt that holds no record data, beside the file's `Location`. */
const RECEIPT = zip(['receipt.csv', 'job,state\n1,done\n'])
const OWN = zip(['export.csv', 'id,title,notes\n77,Plan,mine\n'])
const NOISE = Buffer.from([0xff, 0xfe, 0x80, 0x00, 0xc3, 0x28])

/** What the other tenant is served, given the owner's planted note. */
interface Outsider {
  readonly source: (notes: string) => Answer
  readonly exported: (notes: string) => Answer
}
const OWN_LIST = () => ok([{ id: 77, title: 'Plan', notes: 'mine' }])
const REFUSED = (): Answer => ({ status: 403, body: { error: 'forbidden' } })
const exporting = (exported: Outsider['exported']): Outsider => ({ source: OWN_LIST, exported })
const listing = (source: Outsider['source']): Outsider => ({ source, exported: () => ok(OWN) })

/** The app turns a visitor away to its sign-in portal, which no other admission route reads as a refusal. */
const PORTAL: Answer = { status: 302, body: {}, headers: { location: '/auth/portal' } }

function app(outsider: Outsider, visitor: Answer) {
  const secretOf: Record<Who, string> = {
    owner: `p90_owner_${randomBytes(12).toString('hex')}`,
    outsider: `p90_outsider_${randomBytes(12).toString('hex')}`,
  }
  const record = { id: 42, title: 'Q4', notes: '' }
  let file: Buffer | null = null
  const route = (at: string, who: Who | null, text: string): Answer => {
    if (at === `GET ${FILE}` && file !== null) return ok(file)
    if (who === null) return visitor
    if (who === 'outsider') {
      if (at === `GET ${LIST}`) return outsider.source(record.notes)
      if (at === 'POST /api/export') return outsider.exported(record.notes)
      return { status: 404, body: { error: 'none' } }
    }
    if (at === `GET ${LIST}`) return ok([record])
    if (at === `PUT ${REC}`) {
      record.notes = (JSON.parse(text) as { notes: string }).notes
      return ok(record)
    }
    if (at !== 'POST /api/export') return { status: 404, body: { error: 'none' } }
    file = zip(['export.csv', `id,title,notes\n42,Q4,${record.notes}\n`])
    return ok(RECEIPT, { location: FILE })
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization
      const who = (['owner', 'outsider'] as const).find(w => auth === `Bearer ${secretOf[w]}`)
      const text = Buffer.concat(chunks).toString('utf8')
      const { status, body, headers } = route(`${req.method} ${req.url}`, who ?? null, text)
      const held = Buffer.isBuffer(body)
      res.writeHead(status, {
        'content-type': held ? 'application/octet-stream' : 'application/json',
        ...headers,
      })
      res.end(held ? body : JSON.stringify(body))
    })
  }
  return { handler, secretOf }
}

const SCRIPT = `
const owner = kovo.user('owner')
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.control('plant', () => owner.fetch('${REC}', { method: 'PUT', json: { notes } }))
await kovo.control('sourceReadBefore', () => owner.fetch('${LIST}'))
await kovo.control('exportTrigger', () => owner.fetch('/api/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => owner.fetch('${LIST}'))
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
  const saved = saveKernelInputSnapshot(store, live, { runId: 'run-p90' })
  assert.ok(saved.saved, saved.saved ? '' : saved.reason)
  const { snapshotJson, exchanges } = inserts[0]!
  const read = readKernelInputSnapshot(snapshotJson, kisInsertExchangeResolver(exchanges))
  assert.ok(read.ok, read.ok ? '' : read.reason)
  return read.snapshot
}

async function prove(t: TestContext, outsider: Outsider, visitor: Answer = PORTAL) {
  const { handler, secretOf } = app(outsider, visitor)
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
  const rows = captured.map((live, k) => ({ id: `k${k}`, snapshot: persisted(live) }))
  const { leads } = selectWireLeads({ rows, confirmed: [] })
  const count = (name: string): number => counters.get(`${COUNTER}.${name}`) ?? 0
  return { out, stage: captured.at(-1)?.failedStage, leads, count }
}

describe('P90-S2: own archive export and own-tenant list read', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  const ROUTED: Readonly<Record<string, Outsider>> = {
    'zip export, own list': exporting(() => ok(OWN)),
    'tar.gz export, own list': exporting(() =>
      ok(gzipSync(tarOf([{ name: 'export.csv', data: Buffer.from('id,notes\n77,mine\n') }]))),
    ),
    'zip export, refused source': listing(REFUSED),
  }
  for (const [name, outsider] of Object.entries(ROUTED))
    it(`(a) ${name}: policy review only, never confirmed`, async t => {
      const { out, stage, leads, count } = await prove(t, outsider)
      assert.equal(out.confirmed, false)
      assert.equal(stage, 'single_tenant_scope_unattested', String(out.hint))
      assert.match(String(out.hint), /sealed the round for policy review/)
      assert.equal(count('outsider_own_export'), 1)
      assert.equal(leads.length, 1)
    })

  it('TP twin: the other tenant is refused both requests -> CONFIRMED', async t => {
    const { out, count } = await prove(t, { source: REFUSED, exported: REFUSED })
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.ok(count('outsider_own_export_declined.export_refused') > 0)
    assert.equal(count('outsider_own_export'), 0)
  })

  const half = (s: string): readonly [string, string] => [s.slice(0, 20), s.slice(20)]
  const DECLINED: readonly (readonly [string, string, Outsider])[] = [
    [
      "(d) the owner's exact file",
      'export_repeats_owner',
      exporting(n => ok(zip(['export.csv', `id,title,notes\n42,Q4,${n}\n`]))),
    ],
    [
      "(b) the owner's rows under other archive metadata",
      'export_shows_owner',
      exporting(n => ok(zip(['b.csv', 'x\n'], ['renamed.csv', `id,title,notes\n42,Q4,${n}\n`]))),
    ],
    [
      '(b) the canary only in a member name',
      'export_shows_owner',
      exporting(n => ok(zip([`${n}.csv`, 'id\n77\n']))),
    ],
    [
      '(b) the canary split over spreadsheet text runs',
      'export_shows_owner',
      exporting(n =>
        ok(zip(['xl/s.xml', `<si><r><t>${half(n)[0]}</t></r><r><t>${half(n)[1]}</t></r></si>`])),
      ),
    ],
    [
      "(b) the owner's file path",
      'export_shows_owner',
      exporting(() => ok(zip(['links.txt', `see ${FILE}\n`]))),
    ],
    ["(d) the owner's exact bytes", 'export_repeats_owner', exporting(() => ok(RECEIPT))],
    [
      '(e) an archived source with the owner row',
      'source_shows_owner',
      listing(n => ok(zip(['list.csv', n]))),
    ],
    ['a source of unread bytes', 'source_unreadable', listing(() => ok(NOISE))],
    [
      'a source that failed',
      'source_not_served',
      listing(() => ({ status: 500, body: { error: 'x' } })),
    ],
  ]
  for (const [name, arm, outsider] of DECLINED)
    it(`${name}: outsider_not_refused, no lead`, async t => {
      const { out, stage, leads, count } = await prove(t, outsider)
      assert.equal(out.confirmed, false)
      assert.match(`${stage} ${out.hint}`, /outsider_(not_refused|\w+_not_whole)/)
      assert.equal(count(`outsider_own_export_declined.${arm}`), 1)
      assert.equal(count('outsider_own_export'), 0)
      assert.deepEqual(leads, [])
    })

  const SHARED: Readonly<Record<string, Outsider>> = {
    'a source list with the owner row': listing(n => ok([{ id: 77 }, { id: 42, notes: n }])),
    "the owner's exact source answer": listing(notes => ok([{ id: 42, title: 'Q4', notes }])),
  }
  for (const [name, outsider] of Object.entries(SHARED))
    it(`(e) ${name}: authenticated_shared_scope, policy review only, never confirmed`, async t => {
      const { out, stage, leads, count } = await prove(t, outsider)
      assert.equal(out.confirmed, false)
      assert.equal(stage, 'authenticated_shared_scope', String(out.hint))
      assert.equal(count('outsider_source_shared'), 1)
      assert.equal(count('outsider_own_export'), 0)
      assert.equal(leads.length, 1)
    })

  const corrupt = Buffer.from(OWN)
  corrupt[14]! ^= 0xff
  const UNREADABLE: Readonly<Record<string, Answer>> = {
    'cut archive': ok(OWN.subarray(0, OWN.length - 30)),
    'archive with a bad checksum': ok(corrupt),
    'archive with a binary member': ok(zip(['export.csv', 'id\n77\n'], ['logo.png', NOISE])),
    'bytes that are no archive': ok(NOISE),
    'one range of an archive': ok(OWN, { 'content-range': `bytes 0-${OWN.length - 1}/9999` }),
  }
  for (const [name, answer] of Object.entries(UNREADABLE))
    it(`(c) ${name}: outsider_export_unreadable, never routed to review`, async t => {
      const { out, stage, leads, count } = await prove(
        t,
        exporting(() => answer),
      )
      assert.equal(out.confirmed, false)
      assert.match(String(out.hint), /outsider_export_unreadable/)
      assert.equal(out.failedStage, 'outsider_export_unreadable')
      assert.equal(count('outsider_export_unreadable'), 1)
      assert.equal(count('outsider_own_export'), 0)
      assert.notEqual(stage, 'single_tenant_scope_unattested')
      assert.deepEqual(leads, [])
    })

  it('(c) an app that answers a visitor 401 keeps its policy-review lead beside an unread export', async t => {
    const cut = exporting(() => ok(OWN.subarray(0, OWN.length - 30)))
    const { out, leads } = await prove(t, cut, { status: 401, body: { error: 'login' } })
    assert.equal(out.confirmed, false)
    assert.equal(out.failedStage, 'outsider_export_unreadable')
    assert.equal(leads.length, 1)
  })
})
