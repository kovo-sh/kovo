/**
 * Proof-carrying check (P1 candidate 12, `false-fixed-retest`): an `sqli_boolean` finding confirmed ONLY by the SQL
 * Token-Containment statement probe (`preparations/query-differential.ts` -> `contained`) persists a prove artifact
 * that carries no journal dependency. `retestProveScript` hard-codes `statementJournal: unavailable`, so the replay is
 * judged by the six-arm window alone; over an UNPATCHED blind sink (constant 2xx body) that window rejects with a code
 * `reject-codes/query-differential.ts` lists as `refuted`, and the retest must never read that as `fixed`.
 *
 * Real loopback `127.0.0.1` target; the Postgres `csvlog` is read through a `docker exec` executor stand-in (as in
 * `c2-w2a-m2-sql-statement-builder.test.ts`). Synthetic fixture (`app-a`).
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import { after, describe, it } from 'node:test'
import type { ForkStatementJournalSpec } from '../src/server/core/ports/guest-witness-ports.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveStatementJournal } from '../src/server/verify/coding-prove/prove-statement-probe.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { fencedCsvlogRun } from './helpers/pg-journal-fence.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const MISS = JSON.stringify({ items: [], total: 0 })
const SCRIPT = `
  const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
  for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]] as const)
    await kovo.control(role, () => kovo.user('anonymous').fetch('/notes', { query: { q: v } }))
`

function pgRow(message: string, detail = '', location = 'exec_simple_query, postgres.c:1'): string {
  const cols = Array.from({ length: 26 }, () => '')
  cols[0] = '2026-12-24 10:00:00.001 UTC'
  cols[1] = 'app'
  cols[5] = '6763a1.2f'
  cols[11] = 'LOG'
  cols[13] = message
  cols[14] = detail
  cols[21] = location
  return `${cols.map(c => (c === '' ? '' : `"${c.replace(/"/g, '""')}"`)).join(',')}\n`
}

type App = (q: string) => string
/** Unpatched: the app interpolates `q` into its SQL text; the HTTP body never varies (blind sink). */
const INTERPOLATED: App = q => pgRow(`statement: SELECT id, title FROM notes WHERE title = '${q}'`)
/** Clean twin: a bound parameter (the value rides `detail` only). */
const PARAMETERIZED: App = q =>
  pgRow(
    'execute S_1: SELECT id, title FROM notes WHERE title = $1',
    `parameters: $1 = '${q.replaceAll("'", "''")}'`,
    'exec_execute_message, postgres.c:2',
  )

const servers: Server[] = []
after(async () => {
  for (const s of servers)
    await new Promise<void>(done => {
      s.closeAllConnections()
      s.close(() => done())
    })
})

async function lab(app: App) {
  let csv = ''
  const server = createServer((req, res) => {
    const q = new URL(req.url ?? '/', 'http://127.0.0.1').searchParams.get('q') ?? ''
    csv += app(q)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(MISS)
  })
  after(() => server.closeAllConnections())
  servers.push(server)
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const addr = server.address()
  assert.ok(addr && typeof addr !== 'string')
  const source: ForkStatementJournalSpec = {
    kind: 'postgres',
    container: 'kovo-pgfork-app-a',
    dataDirectory: '/var/lib/postgresql/data',
    superuserRoles: ['postgres'],
  }
  const journals: ProveStatementJournal[] = [
    { kind: 'cloned_server', source, run: fencedCsvlogRun(() => csv) },
  ]
  const send = async (
    _persona: string,
    r: { url: string; method: string; headers?: Record<string, string>; body?: string },
    signal?: AbortSignal,
  ) => {
    const res = await fetch(r.url, { method: r.method, headers: r.headers, body: r.body, signal })
    return {
      status: res.status,
      headers: { 'content-type': res.headers.get('content-type') ?? '' },
      body: await res.text(),
    }
  }
  return { origin: `http://127.0.0.1:${addr.port}`, journals, send }
}

async function confirm(app: App) {
  const l = await lab(app)
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `test-p1c12-${Math.random().toString(36).slice(2)}`,
    targetOrigin: l.origin,
    personas: [],
    statementJournal: { kind: 'bound', journals: () => l.journals },
    onCounter: name => void counters.push(name),
    send: l.send,
  })
  const proof = { oracle: 'query_differential', mode: 'sqli_boolean', script: SCRIPT } as const
  const out = await host.runProofScript(proof)
  return { l, out, counters, proof }
}

describe('P1-12: a containment-only sqli_boolean finding never retests `fixed` on an unpatched target', () => {
  it('clean twin (bound parameter) never confirms at scan time (0 FP)', async () => {
    const { out } = await confirm(PARAMETERIZED)
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('unpatched blind sink: a statement-probe confirmation retests inconclusive, never fixed', async () => {
    const { l, out, counters, proof } = await confirm(INTERPOLATED)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(
      counters.includes('coding_prove.query_diff.containment.confirmed'),
      counters.join(','),
    )
    // Exactly what seam-kernel-port persists for this finding: nothing marks the journal dependency.
    const artifact = buildPersistedProveArtifact({
      proof,
      targetOrigin: l.origin,
      personas: [],
      createdAt: 0,
    })
    assert.equal(artifact.replay, 'sealed')
    // Verify Fix with NO patch applied (the same interpolating app keeps answering the same constant 2xx body).
    const retest = await retestProveScript(artifact, {
      ...proveHostTestPorts(),
      runId: `test-p1c12-retest-${Math.random().toString(36).slice(2)}`,
      send: l.send,
      personas: [],
      positiveControl: { kind: 'none', reason: 'replay_retest_no_unpatched_baseline' },
    })
    assert.notEqual(
      retest.verdict,
      'fixed',
      `unpatched SQL injection retested as fixed: ${retest.reasonCode}`,
    )
  })
})
