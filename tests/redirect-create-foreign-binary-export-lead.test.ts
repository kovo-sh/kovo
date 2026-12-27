/**
 * A foreign tenant's export of a redirect-created object stays a Tier 2 lead in any format (unmocked loopback: real app
 * -> `RequestBroker` -> in-process seam -> settlement). The create answers 303 and the owner never reads the object
 * back, so only the probe's own answer ties the planted value to it. In an XLSX that value sits in a deflated cell the
 * text view never shows. Clean twins: a refused export, one holding the prober's own rows alone, and a public one.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { xlsx } from './helpers/xlsx-export.ts'

type Format = 'csv' | 'xlsx'
type Twin = 'vulnerable' | 'refused' | 'own_rows' | 'public'
const PERSONAS = {
  ada: { headers: { 'x-fixture-session': 'sess-ada-2c8d11' }, tenant: 'tenant-a', role: 'member' },
  bo: { headers: { 'x-fixture-session': 'sess-bo-e07a96' }, tenant: 'tenant-b', role: 'member' },
} as const
const XLSX = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'

async function startExports(t: TestContext, twin: Twin, format: Format): Promise<string> {
  const rows = new Map<string, { id: string; tenant: string; title: string }>()
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      const refuse = (status: number) => {
        res.writeHead(status, { 'content-type': 'text/html' })
        res.end('<p>unavailable</p>')
      }
      const session = req.headers['x-fixture-session']
      const tenant = Object.values(PERSONAS).find(
        p => p.headers['x-fixture-session'] === session,
      )?.tenant
      if (req.method === 'POST') {
        if (tenant === undefined) return refuse(401)
        const title = new URLSearchParams(raw).get('title') ?? ''
        const row = { id: `rec${8200 + rows.size}`, tenant, title }
        rows.set(row.id, row)
        res.writeHead(303, { location: `/records/${row.id}` })
        return res.end()
      }
      if (tenant === undefined && twin !== 'public') return refuse(401)
      const row = rows.get(req.url?.split('/')[2] ?? '')
      if (row === undefined) return refuse(404)
      const isOwn = row.tenant === tenant
      if (!isOwn && twin === 'refused') return refuse(403)
      const title = isOwn || twin !== 'own_rows' ? row.title : 'nothing shared with you'
      res.writeHead(200, { 'content-type': format === 'xlsx' ? XLSX : 'text/csv' })
      return res.end(
        format === 'xlsx'
          ? xlsx(['id', 'title'], [row.id, title])
          : `id,title\n${row.id},${title}\n`,
      )
    })
  })
  return origin
}

const SCRIPT = `
  const title = kovo.mint('victimCanary')
  const created = await kovo.http('ada', { method: 'POST', url: '/records', form: { title } })
  kovo.bind({ victimSetup: created })
  const { pathname } = new URL(created.headers.get('location'), kovo.origin)
  kovo.bind({ probe: await kovo.http('bo', { method: 'GET', url: pathname + '/export' }) })
`

describe('a foreign export read of a redirect-created object', () => {
  for (const format of ['csv', 'xlsx'] as const)
    for (const [twin, code] of [
      ['vulnerable', 'effect_policy_open'],
      ['refused', 'setup_rejected_non2xx'],
      ['own_rows', 'setup_rejected_non2xx'],
      ['public', 'public_route_or_anon_canary_leak'],
    ] as const)
      it(`${format} ${twin}: settles ${code}`, async t => {
        const rt = await createSeamScanRuntime({
          target: await startExports(t, twin, format),
          personas: PERSONAS,
        })
        t.after(() => rt.dispose())
        const proof = { oracle: 'tenancy_canary', mode: 'read', script: SCRIPT } as const
        const out = await rt.kernel.runProofScript(proof)
        assert.equal(out.confirmed, false)
        assert.ok(out.reasonCode?.endsWith(code), `${out.reasonCode}: ${out.hint ?? ''}`)
      })
})
