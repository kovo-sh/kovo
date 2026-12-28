/**
 * P49 Rung 1 (<5s, `$0`, real 127.0.0.1 loopback app, no LLM, no internal mocks): the owner's planting write of an
 * `exported_artifact_download` round, marked by either block that may hold it, through the REAL `CodingProveHost` -> broker -> live
 * egress -> untouched kernel. The owner's planting write is the `plant` arm:
 *   - a `plant` control CONFIRMS on the vulnerable twin; on the clean twin (the download requires the owner's login) the
 *     kernel rejects;
 *   - a `kovo.setup` write is no `plant` arm: the round never reaches the kernel;
 *   - one exchange never fills two arms (the kernel orders `plant < exportTrigger` strictly): each block sends its own.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'

type Who = 'owner' | 'outsider'
const TENANT: Readonly<Record<Who, string>> = { owner: 'tenant-a', outsider: 'tenant-b' }
type AppMode = 'vulnerable' | 'auth_protected'
type Out = readonly [number, unknown, Record<string, string>?]

const REC = '/api/records/42'
const FILE = `${REC}/export.csv`

function app(mode: AppMode) {
  const secretOf: Readonly<Record<Who, string>> = {
    owner: `p49_owner_${randomBytes(12).toString('hex')}`,
    outsider: `p49_outsider_${randomBytes(12).toString('hex')}`,
  }
  const record = { id: 42, notes: '' }
  let file: string | null = null
  const route = (who: Who | null, op: string, body: string): Out => {
    if (op === `GET ${FILE}` && file !== null && (mode === 'vulnerable' || who === 'owner'))
      return [200, file, { 'content-type': 'text/csv', 'content-disposition': 'attachment' }]
    if (who === null) return [401, { error: 'login' }]
    if (who === 'outsider')
      return op === 'POST /api/records/77/export'
        ? [200, { url: '/api/records/77/export.csv' }]
        : [404, { error: 'none' }]
    switch (op) {
      case `PUT ${REC}`:
        record.notes = String((JSON.parse(body) as { notes?: unknown }).notes ?? '')
        return [200, record]
      case `GET ${REC}`:
        return [200, record]
      case `POST ${REC}/export`:
        file = `id,notes\n${record.id},${record.notes}\n`
        return [200, { url: FILE }]
      default:
        return [404, { error: 'none' }]
    }
  }
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const who = (Object.keys(TENANT) as Who[]).find(
        w => req.headers.authorization === `Bearer ${secretOf[w]}`,
      )
      const body = Buffer.concat(chunks).toString('utf8')
      const [status, out, headers] = route(who ?? null, `${req.method} ${req.url}`, body)
      res.writeHead(status, headers ?? { 'content-type': 'application/json' })
      res.end(typeof out === 'string' ? out : JSON.stringify(out))
    })
  }
  return { handler, secretOf }
}

const DOWNLOAD = 'await kovo.probe(async () => kovo.users.anon.fetch((await ex.json()).url))'

/** One round whose owner write `write()` is marked by `plant` (it sets `w`), ending in its one `probe`. */
const script = (
  plant: string,
  probe: string,
): string => `await kovo.user('outsider').fetch('/api/records/77/export', { method: 'POST' })
const notes = kovo.mint('victimCanary')
const write = () => kovo.user('owner').fetch('${REC}', { method: 'PUT', json: { notes } })
let w
${plant}
await kovo.control('sourceReadBefore', () => kovo.user('owner').fetch('${REC}'))
const ex = await kovo.control('exportTrigger', () => kovo.user('owner').fetch('${REC}/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => kovo.user('owner').fetch('${REC}'))
${probe}
`

async function prove(t: TestContext, mode: AppMode, plant: string, probe = DOWNLOAD) {
  const { handler, secretOf } = app(mode)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf)
  t.after(close)
  const out = await host.runProofScript({
    oracle: 'exported_artifact_download',
    script: script(plant, probe),
  })
  return { out, counters }
}

const evaluated = (counters: ReadonlyMap<string, number>): number =>
  [...counters].filter(([k]) => k.startsWith('coding_prove.exported_artifact_read.causal_')).length

const PLANT = "w = await kovo.control('plant', write)"

describe('P49 exported_artifact_download: the owner write fills the plant arm', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('vulnerable twin: a plant control -> CONFIRMED', async t => {
    const { out, counters } = await prove(t, 'vulnerable', PLANT)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.ok((counters.get('coding_prove.exported_artifact_read.causal_confirmed') ?? 0) > 0)
  })

  it('auth-protected clean twin: a plant control -> the kernel rejects', async t => {
    const { out, counters } = await prove(t, 'auth_protected', PLANT)
    assert.equal(out.confirmed, false)
    assert.ok(evaluated(counters) > 0, 'the request reaches the kernel')
    assert.equal(out.reasonCode, 'causal_effect_unwitnessed', String(out.hint))
    assert.match(out.hint ?? '', /probe_not_anonymous_read/)
  })

  it('fail closed: a kovo.setup write is no plant arm', async t => {
    const { out, counters } = await prove(t, 'vulnerable', 'w = await kovo.setup(write)')
    assert.equal(out.confirmed, false)
    assert.equal(evaluated(counters), 0)
    assert.equal(out.reasonCode, 'missing_witness_role', String(out.hint))
  })

  for (const held of ['plant', 'victimSetup'])
    for (const slot of ['exportTrigger', 'sourceReadBefore'])
      it(`fail closed: the ${held} exchange never fills ${slot} too`, async t => {
        const twice = `await kovo.control('${held}', write)\nawait kovo.control('${slot}', () => w)`
        const { out, counters } = await prove(t, 'vulnerable', `w = ${twice}`)
        assert.equal(out.confirmed, false)
        assert.equal(evaluated(counters), 0)
        assert.equal(out.reasonCode, 'sandbox_api_misuse')
        assert.match(out.hint ?? '', /control must await at least one request/)
      })

  it('fail closed: nor the download', async t => {
    const { out, counters } = await prove(t, 'vulnerable', PLANT, 'await kovo.probe(() => w)')
    assert.equal(out.confirmed, false)
    assert.equal(evaluated(counters), 0)
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.match(out.hint ?? '', /probe must await at least one request/)
  })
})
