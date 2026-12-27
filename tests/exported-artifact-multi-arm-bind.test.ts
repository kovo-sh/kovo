/**
 * P49 Rung 1 (<5s, `$0`, real 127.0.0.1 loopback app, no LLM, no internal mocks): one exchange named by several
 * `kovo.bind` arms of an `exported_artifact_download` round, through the REAL `CodingProveHost` -> broker -> live
 * egress -> untouched kernel. The owner's planting write is both the generic `victimSetup` (what `setup` resolves to)
 * and the `plant` arm:
 *   - restating it in either order, or in one call, binds once and CONFIRMS on the vulnerable twin;
 *   - the clean twin (the download requires the owner's login) still rejects in the kernel;
 *   - two arms the kernel orders strictly (`plant < exportTrigger`) stay refused, naming the order to send instead.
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

/** One round whose owner write `w` is bound by `bindPlant`. */
const script = (
  bindPlant: string,
): string => `await kovo.user('outsider').fetch('/api/records/77/export', { method: 'POST' })
const w = await kovo.user('owner').fetch('${REC}', { method: 'PUT', json: { notes: kovo.mint('victimCanary') } })
${bindPlant}
kovo.bind({ sourceReadBefore: await kovo.user('owner').fetch('${REC}') })
const ex = await kovo.user('owner').fetch('${REC}/export', { method: 'POST' })
kovo.bind({ exportTrigger: ex })
kovo.bind({ sourceReadAfter: await kovo.user('owner').fetch('${REC}') })
kovo.bind({ probe: await kovo.users.anon.fetch((await ex.json()).url) })
`

async function prove(t: TestContext, mode: AppMode, bindPlant: string) {
  const { handler, secretOf } = app(mode)
  const listener = await listenDisposable(t, handler)
  const { host, counters, close } = exportedArtifactLiveHost(listener.origin, TENANT, secretOf)
  t.after(close)
  const out = await host.runProofScript({
    oracle: 'exported_artifact_download',
    script: script(bindPlant),
  })
  return { out, counters }
}

const evaluated = (counters: ReadonlyMap<string, number>): number =>
  [...counters].filter(([k]) => k.startsWith('coding_prove.exported_artifact_read.causal_')).length

const RESTATED = [
  ['victimSetup, then plant', 'kovo.bind({ victimSetup: w })\nkovo.bind({ plant: w })'],
  ['plant, then victimSetup', 'kovo.bind({ plant: w })\nkovo.bind({ victimSetup: w })'],
  ['setup and plant in one call', 'kovo.bind({ setup: w, plant: w })'],
] as const

describe('P49 exported_artifact_download: one exchange, several kovo.bind arms', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  for (const [label, bindPlant] of RESTATED) {
    it(`vulnerable twin: ${label} -> CONFIRMED`, async t => {
      const { out, counters } = await prove(t, 'vulnerable', bindPlant)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
      assert.ok((counters.get('coding_prove.exported_artifact_read.causal_confirmed') ?? 0) > 0)
    })

    it(`auth-protected clean twin: ${label} -> the kernel rejects`, async t => {
      const { out, counters } = await prove(t, 'auth_protected', bindPlant)
      assert.equal(out.confirmed, false)
      assert.ok(evaluated(counters) > 0, 'the request reaches the kernel')
      assert.equal(out.reasonCode, 'causal_effect_unwitnessed', String(out.hint))
      assert.match(out.hint ?? '', /probe_not_anonymous_read/)
    })
  }

  for (const held of ['plant', 'victimSetup'])
    it(`fail closed: one exchange as ${held} and exportTrigger is refused with the order to send`, async t => {
      const { out, counters } = await prove(
        t,
        'vulnerable',
        `kovo.bind({ ${held}: w })\nkovo.bind({ exportTrigger: w })`,
      )
      assert.equal(out.confirmed, false)
      assert.equal(evaluated(counters), 0)
      assert.equal(out.reasonCode, 'sandbox_api_misuse')
      assert.match(
        out.hint ?? '',
        new RegExp(
          `already holds slot "${held}": send a separate request for "exportTrigger" ` +
            '\\(host order: plant > sourceReadBefore > exportTrigger > sourceReadAfter > probe\\)',
        ),
      )
    })

  it('fail closed: victimSetup restates only plant, never the download or a source read', async t => {
    for (const slot of ['probe', 'sourceReadBefore']) {
      const { out } = await prove(
        t,
        'vulnerable',
        `kovo.bind({ victimSetup: w })\nkovo.bind({ ${slot}: w })`,
      )
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse')
      assert.match(out.hint ?? '', /already holds slot "victimSetup"/)
    }
  })
})
