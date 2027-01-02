/**
 * The other-tenant source-read control of the `exported_artifact_read` producer, when that tenant's recorded answers
 * differ over time (real 127.0.0.1 loopback app through the real prove host, broker, fact log and kernel; `$0`).
 *
 * Synthetic `app-a`: the owner creates a record, then exports it, and the export intentionally shares that record with
 * the other tenant. The outsider's read of it answers `404` before the export and `200` (canary shown) after it, so its
 * download of the export file is granted access. The producer must cite the served read, never the earlier `404`.
 * The plant CREATES the record, so both host rounds start from an unshared one (on one fixed record the share outlives
 * round 1 and round 2 rejects on its own). Needs a Node whose test runner enables no promise hooks (24.23+, 26.14).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'

type Who = 'owner' | 'outsider'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
const RECORDS = '/api/records'

/**
 * `shares_on_export`: the export grants the outsider the record; `private_record`: only the file is unguarded;
 * `bounces_export`: as `private_record`, and a credential-free export is redirected to `/login` instead of a `401`;
 * `opens_export`: as `bounces_export` until the owner exported, then a credential-free export is served.
 */
type AppMode = 'shares_on_export' | 'private_record' | 'bounces_export' | 'opens_export'
type Out = readonly [number, unknown, Record<string, string>?]
interface Rec {
  readonly id: number
  readonly notes: string
  exported: boolean
  /** Every answer the outsider got on the record itself, in arrival order. */
  readonly outsiderReads: number[]
  /** Every answer a credential-free export of the record got, in arrival order. */
  readonly anonExports: number[]
}

function app(mode: AppMode) {
  const secretOf: Record<Who, string> = {
    owner: `xa_owner_${randomBytes(12).toString('hex')}`,
    outsider: `xa_outsider_${randomBytes(12).toString('hex')}`,
  }
  const records: Rec[] = []
  const none: Out = [404, { error: 'none' }]
  const view = (r: Rec) => ({ id: r.id, notes: r.notes })
  const route = (who: Who | null, method: string, path: string, raw: string): Out => {
    if (who === null) {
      const target = records.find(r => path === `${RECORDS}/${r.id}/export`)
      const bounces = mode === 'bounces_export' || mode === 'opens_export'
      if (!bounces || method !== 'POST' || target === undefined) return [401, { error: 'login' }]
      const open = mode === 'opens_export' && target.exported
      target.anonExports.push(open ? 200 : 302)
      return open ? [200, { url: `${path}.csv` }] : [302, '', { location: '/login' }]
    }
    if (method === 'POST' && path === RECORDS) {
      const notes = String((JSON.parse(raw) as { notes?: unknown }).notes ?? '')
      const made: Rec = {
        id: 42 + records.length,
        notes,
        exported: false,
        outsiderReads: [],
        anonExports: [],
      }
      records.push(made)
      return [201, view(made)]
    }
    const [id, leaf, ...rest] = path.slice(RECORDS.length + 1).split('/')
    const rec = records.find(r => String(r.id) === id)
    if (rec === undefined || rest.length > 0) return none
    switch (`${method} ${leaf ?? ''}`) {
      case 'GET ': {
        const readable = who === 'owner' || (mode === 'shares_on_export' && rec.exported)
        if (who === 'outsider') rec.outsiderReads.push(readable ? 200 : 404)
        return readable ? [200, view(rec)] : none
      }
      case 'POST export':
        if (who !== 'owner') return [403, { error: 'forbidden' }]
        rec.exported = true
        return [200, { url: `${path}.csv` }]
      case 'GET export.csv':
        if (!rec.exported) return none
        return [
          200,
          `id,notes\n${rec.id},${rec.notes}\n`,
          { 'content-type': 'text/csv', 'content-disposition': 'attachment' },
        ]
      default:
        return none
    }
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization
      const who = (Object.keys(TENANT) as Who[]).find(w => auth === `Bearer ${secretOf[w]}`) ?? null
      const raw = Buffer.concat(chunks).toString('utf8')
      const [status, out, headers] = route(who, req.method ?? 'GET', req.url ?? '/', raw)
      res.writeHead(status, headers ?? { 'content-type': 'application/json' })
      res.end(typeof out === 'string' ? out : JSON.stringify(out))
    })
  }
  return { handler, secretOf, records }
}

/** An extra read or export the script sends before the owner's export, so its refusal is the slot's earliest answer. */
type Early = 'none' | 'outsider_read' | 'anon_export'
const EARLY: Readonly<Record<Early, string>> = {
  none: '',
  outsider_read: "await kovo.user('outsider').fetch(rec)",
  anon_export: "await kovo.users.anon.fetch(rec + '/export', { method: 'POST' })",
}

const script = (early: Early): string => `const owner = kovo.user('owner')
const notes = kovo.mint('mutationCanary')
const made = await kovo.control('plant', () => owner.fetch('${RECORDS}', { method: 'POST', json: { notes } }))
const rec = '${RECORDS}/' + (await made.json()).id
await kovo.control('sourceReadBefore', () => owner.fetch(rec))
${EARLY[early]}
const ex = await kovo.control('exportTrigger', () => owner.fetch(rec + '/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => owner.fetch(rec))
const file = (await ex.json()).url
await kovo.probe(() => kovo.user('outsider').fetch(file))
`

async function prove(t: TestContext, mode: AppMode, early: Early) {
  const { handler, secretOf, records } = app(mode)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf)
  t.after(close)
  const out = await host.runProofScript({
    oracle: 'exported_artifact_download',
    script: script(early),
  })
  const evaluated = [...counters.keys()].some(k =>
    k.startsWith('coding_prove.exported_artifact_read.causal_'),
  )
  assert.ok(evaluated, `the request reaches the kernel (${out.reasonCode}: ${out.hint})`)
  return { out, reads: records.map(r => r.outsiderReads), records }
}

describe('exported_artifact_read: a served control answer is never hidden by an earlier refusal', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('TP twin: the record stays private, only its export file is unguarded -> CONFIRMED', async t => {
    const { out, reads } = await prove(t, 'private_record', 'outsider_read')
    for (const answers of reads) assert.deepEqual(answers, [404, 404])
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })

  it('clean twin: the export shares the record, no early outsider read -> outsider_not_refused', async t => {
    const { out, reads } = await prove(t, 'shares_on_export', 'none')
    for (const answers of reads) assert.deepEqual(answers, [200])
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /outsider_not_refused/)
  })

  it('clean twin: the same share after an early outsider 404 -> outsider_not_refused', async t => {
    const { out, reads } = await prove(t, 'shares_on_export', 'outsider_read')
    // The host's own control send is each round's second read: it was served the record.
    for (const answers of reads) assert.deepEqual(answers, [404, 200])
    assert.equal(out.confirmed, false, 'a served outsider source read must void the proof')
    assert.match(out.hint ?? '', /outsider_not_refused/)
  })

  it('TP twin: every credential-free export is bounced to login, early and late -> CONFIRMED', async t => {
    const { out, records } = await prove(t, 'bounces_export', 'anon_export')
    for (const { anonExports } of records) assert.deepEqual(anonExports, [302, 302])
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })

  it('clean twin: a credential-free export served after an early login bounce -> anon_not_auth_guarded', async t => {
    const { out, records } = await prove(t, 'opens_export', 'anon_export')
    for (const { anonExports } of records) assert.deepEqual(anonExports, [302, 200])
    assert.equal(out.confirmed, false, 'a served credential-free export must void the proof')
    assert.match(out.hint ?? '', /anon_not_auth_guarded/)
  })
})
