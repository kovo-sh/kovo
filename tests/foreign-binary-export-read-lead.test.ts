/**
 * A foreign tenant's binary export stays a Tier 2 lead (unmocked loopback: real app -> `RequestBroker` -> in-process seam
 * -> settlement). The owner's value sits in a deflated XLSX cell, so the text view of the body never shows it; the
 * standing settlement reads the export's decoded leaves. Clean twins: a refused export, and one that holds the
 * prober's own rows alone.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { xlsx } from './helpers/xlsx-export.ts'

type Twin = 'vulnerable' | 'refused' | 'own_rows'
const PERSONAS = {
  ada: { headers: { 'x-fixture-session': 'sess-ada-5b1e70' }, tenant: 'tenant-a', role: 'member' },
  bo: { headers: { 'x-fixture-session': 'sess-bo-93cf24' }, tenant: 'tenant-b', role: 'member' },
} as const
const XLSX = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'

async function startExports(t: TestContext, twin: Twin): Promise<string> {
  const rows = new Map<string, { id: string; tenant: string; title: string }>()
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      const json = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const session = req.headers['x-fixture-session']
      const tenant = Object.values(PERSONAS).find(
        p => p.headers['x-fixture-session'] === session,
      )?.tenant
      if (tenant === undefined) return json(401, { error: 'unauthorized' })
      if (req.method === 'POST') {
        const row = { id: `rec${7100 + rows.size}`, tenant, title: String(JSON.parse(raw).title) }
        rows.set(row.id, row)
        return json(201, { id: row.id, title: row.title })
      }
      const row = rows.get(req.url?.split('/')[3] ?? '')
      if (row === undefined) return json(404, { error: 'not_found' })
      const isOwn = row.tenant === tenant
      if (!isOwn && twin === 'refused') return json(403, { error: 'forbidden' })
      const title = isOwn || twin === 'vulnerable' ? row.title : 'nothing shared with you'
      res.writeHead(200, { 'content-type': XLSX })
      return res.end(xlsx(['id', 'title'], [row.id, title]))
    })
  })
  return origin
}

const SCRIPT = `
  const title = kovo.mint('victimCanary')
  const created = await kovo.http('ada', { method: 'POST', url: '/api/records', json: { title } })
  kovo.bind({ victimSetup: created })
  const { id } = await created.json()
  kovo.bind({ probe: await kovo.http('bo', { method: 'GET', url: '/api/records/' + id + '/export' }) })
`

describe('a foreign binary export read', () => {
  for (const [twin, code] of [
    ['vulnerable', 'effect_policy_open'],
    ['refused', 'probe_not_ok_or_empty_data'],
    ['own_rows', 'canary_absent_from_probe_data'],
  ] as const)
    it(`${twin}: settles ${code}`, async t => {
      const rt = await createSeamScanRuntime({
        target: await startExports(t, twin),
        personas: PERSONAS,
      })
      t.after(() => rt.dispose())
      const proof = { oracle: 'tenancy_canary', mode: 'read', script: SCRIPT } as const
      const out = await rt.kernel.runProofScript(proof)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, code, out.hint ?? '')
    })
})
