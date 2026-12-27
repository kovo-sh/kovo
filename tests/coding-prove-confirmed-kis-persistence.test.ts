/**
 * Coding-prove KIS persistence contract: a `tenancy_canary` confirmed by `runProofScript` on the production in-process
 * seam persists `outcome = 'confirmed'` kernel-input snapshots whose probe exchange ids are cited by the persisted
 * finding, and each persisted capsule replays offline (`evaluateSnapshot(sanitizeKernelInputSnapshot(kis))`) to the
 * same confirmed verdict.
 */
import assert from 'node:assert/strict'
import type { RequestListener } from 'node:http'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { Store } from '../src/server/store.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { sanitizeKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** Two-tenant record API that serves an owner's record to a signed-out read (the confirmed anonymous read). */
function recordApi(): RequestListener {
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  let nextId = 100
  return (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = String(req.headers['x-session'] ?? '')
      const path = new URL(req.url ?? '/', 'http://localhost').pathname
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (!auth && req.method !== 'GET') return send(401, { error: 'unauthorized' })
      if (req.method === 'POST' && path === '/api/records') {
        const { note } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { note: string }
        const rec = {
          id: String(++nextId),
          tenant: auth === 'tok-a' ? 'tenant-a' : 'tenant-b',
          note,
        }
        records.set(rec.id, rec)
        return send(201, rec)
      }
      const rec = /^\/api\/records\/(\d+)$/.exec(path) && records.get(path.split('/').at(-1)!)
      const tenant = auth === 'tok-a' ? 'tenant-a' : 'tenant-b'
      if (rec && auth && rec.tenant !== tenant) return send(403, { error: 'forbidden' })
      if (req.method === 'GET' && rec) return send(200, rec)
      return send(404, { error: 'not_found' })
    })
  }
}

const READ_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('victim', {
    method: 'POST', url: '/api/records', json: { note: canary },
  }); kovo.bind({ victimSetup: created });
  const rec = (await created.json());
  await kovo.http('anonymous', { method: 'POST', url: '/api/records', json: { note: 'draft' } });
  await kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id });
  await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url: '/api/records/' + rec.id }) });
`

test(
  'a coding-prove confirmed tenancy_canary persists confirmed KIS rows that replay offline as confirmed',
  { timeout: 5_000 },
  async t => {
    const listener = await listenDisposable(t, recordApi())
    const rt = await createSeamScanRuntime({
      target: listener.origin,
      personas: {
        victim: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
        peer: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
      },
    })
    t.after(() => rt.dispose())

    const proof = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: READ_SCRIPT,
    })
    assert.equal(proof.confirmed, true, JSON.stringify(proof))
    assert.ok(proof.receiptId, 'the confirmed receipt persists as a run finding')

    const store = rt.cell.seam.storage
    assert.ok(store instanceof Store, 'the in-process seam runs over a real sqlite Store')
    const sqlite = join(store.directory, 'kovo.sqlite')
    const db = new DatabaseSync(sqlite, { readOnly: true })
    const runId = rt.cell.run.id
    const findings = db
      .prepare("SELECT finding FROM findings WHERE run_id = ? AND status = 'confirmed'")
      .all(runId)
      .map(row => JSON.parse(String(row.finding)) as { exchangeIds: string[] })
    const kisRows = db
      .prepare('SELECT oracle, outcome, snapshot_json FROM kernel_input_snapshots WHERE run_id = ?')
      .all(runId)
    db.close()
    assert.equal(findings.length, 1)
    const cited = new Set(findings[0]!.exchangeIds)
    const confirmed = kisRows.filter(row => row.outcome === 'confirmed')
    // One confirmed capsule per isolated round, each keyed by a probe exchange the finding cites.
    assert.equal(confirmed.length, 2, JSON.stringify(kisRows.map(r => [r.oracle, r.outcome])))
    for (const row of confirmed) {
      assert.equal(row.oracle, 'tenancy_canary')
      const snapshot = parseKernelInputSnapshot(String(row.snapshot_json), sha256 =>
        store.readKisExchange(runId, sha256),
      )
      assert.ok(snapshot && snapshot.verdict.confirmed === true)
      assert.ok(cited.has(snapshot.claims.probe), 'the finding cites the snapshot probe exchange')
      const replay = evaluateSnapshot(sanitizeKernelInputSnapshot(snapshot))
      assert.equal(replay?.confirmed, true, JSON.stringify(replay))
    }
  },
)
