/**
 * A stored `query_differential` round whose recorded created id equals another leaf of the trigger URL (org `9` runs its
 * filter `9`): the host re-aims only the binding's slot, so the parent id stays put on every replay. Drives the real
 * prove host over loopback against the interpreting app and its parameterized clean twin.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'

import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Carrier = 'path' | 'query'
type Mode = 'interpreted' | 'parameterized'

const ORG = '9'
/** The script sends base, base, true, false: the false store creates filter `9`, the org's own id. */
const FIRST_ID = 6

async function filtersApp(t: TestContext, mode: Mode): Promise<{ origin: string; runs: string[] }> {
  const saved = new Map<string, string>()
  const runs: string[] = []
  let next = FIRST_ID
  const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', c => (body += c))
    req.on('end', () => {
      const json = (status: number, value: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const url = new URL(req.url ?? '/', 'http://target.invalid')
      if (req.method === 'POST') {
        const id = next++
        saved.set(String(id), String((JSON.parse(body) as { filter?: unknown }).filter ?? ''))
        return json(201, { id })
      }
      const [, , , pathOrg, , pathId] = url.pathname.split('/')
      const org = url.searchParams.get('org id') ?? pathOrg
      const id = url.searchParams.get('filter') ?? pathId ?? ''
      const filter = saved.get(id)
      if (filter !== undefined) runs.push(`${org}/${id}`)
      if (org !== ORG || filter === undefined) return json(404, { error: 'no such filter' })
      const eq = /(\d+)\s*=\s*(\d+)/.exec(filter)
      const shown = mode === 'interpreted' ? !eq || Number(eq[1]) === Number(eq[2]) : filter === '1'
      return json(200, { rows: shown ? [{ label: 'alpha-record' }] : [] })
    })
  })
  return { origin, runs }
}

const RUN_URL: Record<Carrier, string> = {
  path: `/api/orgs/${ORG}/filters/\${id}/run`,
  query: `/api/run?org%20id=${ORG}&filter=\${id}`,
}

const scriptOf = (carrier: Carrier): string => `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const store = v => kovo.http('anonymous', { method: 'POST', url: '/api/orgs/${ORG}/filters', json: { filter: v } });
  const run = async saved => {
    const { id } = await saved.json();
    return kovo.http('anonymous', { method: 'GET', url: \`${RUN_URL[carrier]}\` });
  };
  await store(bp.base);
  kovo.bind({ baseline: await store(bp.base) });
  await run(await store(bp.trueArm));
  await run(await store(bp.falseArm));
`

for (const carrier of ['path', 'query'] as const)
  for (const mode of ['interpreted', 'parameterized'] as const)
    test(`${mode} filter whose created id equals its org id (${carrier})`, async t => {
      const app = await filtersApp(t, mode)
      const rt = await createSeamScanRuntime({ target: app.origin })
      t.after(() => rt.dispose())
      const out = await rt.kernel.runProofScript({
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script: scriptOf(carrier),
      })
      assert.equal(out.confirmed, mode === 'interpreted', JSON.stringify(out))
      assert.ok((rt.counters()['coding_prove.query_diff.stored_randomized_replay'] ?? 0) > 0)
      // The recorded false trigger really collided, and every replayed trigger kept its org.
      assert.equal(app.runs[1], `${ORG}/${ORG}`)
      assert.ok(app.runs.length > 2)
      assert.deepEqual([...new Set(app.runs.map(r => r.split('/')[0]))], [ORG])
    })
