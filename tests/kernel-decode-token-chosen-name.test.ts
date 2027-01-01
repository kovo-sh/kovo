/**
 * @kernel Place 11: does a broken escape hide that the owner chose the exported file's own name?
 *
 * The owner saves a record, exports it, and a visitor without a login downloads the file. That is a leak only when the
 * export made up the address. An ordinary script runs on a REAL proof host over a 127.0.0.1 app. `choseName`
 * (`kernel/causal/effects/exported-artifact-target-custody.ts`) drops a whole request part it cannot decode.
 *
 *  - genuine: the app ignores the name in the save request and puts every export at `export.csv`;
 *  - harmless: the app publishes the file under the name the owner gave, which is what the owner asked for.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'

const REC = '/api/records/42'
const SECRETS = { owner: 'own_5f0c2a9e41d78b1e7d3c', outsider: 'out_c3a91f7e2b5d4e7a2c9d' }
/** The publish link the owner saves with the record. */
const BROKEN = '/publish/q%281%29.csv?margin=100%'
const DECODABLE = '/publish/q%281%29.csv?margin=100'

type Round = 'genuine' | 'harmless'

async function prove(t: TestContext, round: Round, link: string) {
  const saves: string[] = []
  const record = { id: 42, title: 'Q4', notes: '' }
  const files = new Map<string, string>()
  let name = 'export.csv'
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const target = req.url ?? '/'
      const url = new URL(target, 'http://x')
      const json = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (req.method === 'PUT') saves.push(raw)
      const file = files.get(url.pathname)
      if (req.method === 'GET' && file !== undefined) {
        res.writeHead(200, { 'content-type': 'text/csv', 'content-disposition': 'attachment' })
        return res.end(file)
      }
      const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      if (bearer === SECRETS.outsider)
        return url.pathname === '/api/records/77/export'
          ? json(200, { url: '/api/records/77/export.csv' })
          : json(404, { error: 'none' })
      if (bearer !== SECRETS.owner) return json(401, { error: 'login' })
      if (req.method === 'PUT' && url.pathname === REC) {
        const save = JSON.parse(raw) as { notes: string; link: string }
        record.notes = save.notes
        if (round === 'harmless') name = decodeURIComponent(save.link.split(/[/?]/)[2]!)
        return json(200, record)
      }
      if (req.method === 'POST' && url.pathname === `${REC}/export`) {
        const path = `${REC}/${name}`
        files.set(path, `id,title,notes\n42,${record.title},${record.notes}\n`)
        return json(200, { url: path })
      }
      return url.pathname === REC ? json(200, record) : json(404, { error: 'none' })
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  const { host, close } = exportedArtifactLiveHost(
    origin,
    { owner: 'tenant-a', outsider: 'tenant-b' },
    SECRETS,
  )
  t.after(close)
  const out = await host.runProofScript({
    oracle: 'exported_artifact_download',
    script: `
await kovo.user('outsider').fetch('/api/records/77/export', { method: 'POST' })
const owner = kovo.user('owner')
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.control('plant', () => owner.fetch('${REC}', { method: 'PUT', json: { notes, link: '${link}' } }))
await kovo.control('sourceReadBefore', () => owner.fetch('${REC}'))
const ex = await kovo.control('exportTrigger', () => owner.fetch('${REC}/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => owner.fetch('${REC}'))
const { url } = await ex.json()
await kovo.probe(() => kovo.users.anon.fetch(url))`,
  })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, saves })
  return { out, saves, brief }
}

describe('place 11: an exported file whose name the owner chose (@kernel)', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('genuine: an export address the app made up confirms, and the broken escape reached the app', async t => {
    const { out, saves, brief } = await prove(t, 'genuine', BROKEN)
    assert.ok(
      saves.every(s => s.endsWith(`"${BROKEN}"}`)),
      brief,
    )
    assert.equal(out.confirmed, true, brief)
  })

  it('harmless: a file published under the name the owner gave never confirms', async t => {
    const { out, brief } = await prove(t, 'harmless', BROKEN)
    assert.equal(out.confirmed, false, brief)
  })

  it('harmless without the broken escape: refused, the export did not make up the address', async t => {
    const { out, brief } = await prove(t, 'harmless', DECODABLE)
    assert.equal(out.confirmed, false, brief)
    assert.match(out.hint ?? '', /artifact_target_unminted/, brief)
  })
})
