/**
 * EP-PROBE-ISO P0-4 + P0-2 over the production spine: every host seam edge E5-E11 reaches the run's `RunGraph.trace`
 * from a real tenancy proof, and the prove host reads each prior-run grant's exchange-time credential custody.
 *
 * Real loopback: a `node:http` items fixture <- the production in-process seam (`createInProcessExecutionSeam`: real
 * `RequestBroker`, `live-egress` fact recording, `buildV9LiveSeam` event sink) bound through
 * `buildCodingSwarmRuntimeFromSeam`. The counters are read off the cell's `graph.trace` snapshot (never the bridge's own
 * counter map), so a seam edge that only bumps the bridge map fails here. A clean twin keeps 0 FP.
 * Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { isSeamCounter } from '../src/server/core/ports/run-graph.ts'
import {
  ROUND_VIEW_PROJECTED,
  roundViewCredentialCounter,
} from '../src/server/verify/coding-prove/prove-derived-copy-plan.ts'
import {
  PRIOR_RUN_GRANTS_CUSTODY_READ,
  PRIOR_RUN_GRANTS_CUSTODY_UNRECORDED,
  PRIOR_RUN_GRANTS_PROJECTED,
  PRIOR_RUN_GRANTS_RUN_AXIS_STAMPED,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** EP-PROBE-ISO host seam edges E5-E11 (`run-graph.ts` `EP_PROBE_ISO_SEAM_COUNTERS`; E10 retired with `kovo.seed`). */
const EDGES = {
  E5: ROUND_VIEW_PROJECTED,
  E6: roundViewCredentialCounter('vault_bound'),
  E7: PRIOR_RUN_GRANTS_PROJECTED,
  E8: PRIOR_RUN_GRANTS_RUN_AXIS_STAMPED,
  E9: 'ep_probe_iso.quiesce_window.run_window_minted',
  E11: PRIOR_RUN_GRANTS_CUSTODY_READ,
} as const

type Twin = 'vulnerable' | 'clean'

const send = (res: ServerResponse, status: number, value: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Items keyed by integer id, read by their owner tenant alone; `vulnerable` also serves a signed-out read. */
async function harness(t: TestContext, twin: Twin) {
  const items = new Map<string, { tenant: string; name: string }>()
  let next = 0
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const session = req.headers['x-session']
      const tenant = session === 'tenant-a' || session === 'tenant-b' ? session : null
      const skipsAuth = twin === 'vulnerable' && req.method === 'GET'
      if (!tenant && !skipsAuth) return send(res, 401, { error: 'unauthenticated' })
      const path = new URL(req.url ?? '/', 'http://fixture').pathname
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = (raw ? JSON.parse(raw) : {}) as Record<string, string>
      if (tenant && req.method === 'POST' && path === '/items') {
        const n = ++next
        items.set(String(n), { tenant, name: String(body.name ?? '') })
        return send(res, 200, { id: n, name: body.name })
      }
      if (req.method === 'GET' && path === '/me') return send(res, 200, { tenant })
      const item = items.get(path.split('/')[2] ?? '')
      if (req.method !== 'GET' || !path.startsWith('/items/') || !item)
        return send(res, 404, { error: 'not found' })
      if (tenant && item.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
      return send(res, 200, { id: Number(path.split('/')[2]), name: item.name })
    })
  })
  const runtime = await createSeamScanRuntime({
    target: listener.origin,
    personas: {
      owner: { headers: { 'x-session': 'tenant-a' }, tenant: 'tenant-a', role: 'member' },
      other: { headers: { 'x-session': 'tenant-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  t.after(() => runtime.dispose())
  return runtime
}

/** An earlier explore hop of each persona: the run-log prior-run grant candidates of the later proof round. */
const EXPLORE = `
  await kovo.http('owner', { method: 'GET', url: '/me' });
  await kovo.http('other', { method: 'GET', url: '/me' });
`

/** The owner's canary-carrying create and readback, the refused signed-out create and
 * outsider read, then the signed-out read probe. */
const PROOF = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('owner', {
    method: 'POST', url: '/items', json: { name: canary },
  }); kovo.bind({ victimSetup: created });
  const url = '/items/' + (await created.json()).id;
  kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url }) });
  await kovo.http('anonymous', { method: 'POST', url: '/items', json: { name: 'draft' } });
  await kovo.http('other', { method: 'GET', url });
  await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url }) });
`

async function proveOverLoopback(t: TestContext, twin: Twin) {
  const runtime = await harness(t, twin)
  const explored = await runtime.kernel.runExploreScript!({
    script: EXPLORE,
  })
  assert.equal(explored.ok, true, JSON.stringify(explored))
  const out = await runtime.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: PROOF,
  })
  // The run graph's seam trace (plus `seam.in_process.*`), never the bridge's own counter map.
  return { out, trace: runtime.cell.counters() }
}

describe('EP-PROBE-ISO seam edges E5-E11 reach the production run trace (loopback)', () => {
  for (const twin of ['vulnerable', 'clean'] as const) {
    it(`${twin} twin: every edge counter is > 0 on RunGraph.trace`, async t => {
      const { out, trace } = await proveOverLoopback(t, twin)
      assert.equal(out.confirmed, twin === 'vulnerable', JSON.stringify(out))
      for (const [edge, name] of Object.entries(EDGES)) {
        assert.ok(isSeamCounter(name), `${edge} ${name} is a registered seam counter`)
        assert.ok((trace[name] ?? 0) > 0, `${edge} ${name} reached the run trace`)
      }
      // P0-2: every prior-run persona hop was recorded with its exchange-time custody by the production writer.
      assert.equal(trace[PRIOR_RUN_GRANTS_CUSTODY_UNRECORDED] ?? 0, 0)
    })
  }
})

/** Every `src/server` / `worker` source file (tests excluded). */
function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap(name => {
    const path = join(dir, name)
    if (name === 'node_modules' || name === 'dist') return []
    if (statSync(path).isDirectory()) return sourceFiles(path)
    return /\.[cm]?[jt]s$/.test(name) ? [path] : []
  })
}

describe('EP-PROBE-ISO P0-2: no host-synthesized persona credential token', () => {
  it('no production source emits a `kovo-credential:persona:` label-keyed credential stamp', () => {
    const root = join(import.meta.dirname, '..')
    const hits = ['src/server', 'worker']
      .flatMap(d => sourceFiles(join(root, d)))
      .filter(f => readFileSync(f, 'utf8').includes('kovo-credential:persona'))
    assert.deepEqual(hits, [])
  })
})
