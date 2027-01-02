/**
 * pmr-2b553cc963a3: a chain terminal that answers the caller's own records under the path's tenant name settles only
 * when the host's own-tenant reads were decided. Ordinary multi-step scripts run on a REAL proof host over a
 * 127.0.0.1 app whose own-tenant reads fail on the wire.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const HANDLE = 'shr_live_7c41e9a2b8d05f36'
const COUNTER = 'coding_prove.chain_own_baseline'
const ROWS = [{ id: 'inv_1', tenant_id: 'org-a', amount_cents: 1200 }]

type Fault = (res: ServerResponse) => void
const json =
  (status: number, body: unknown): Fault =>
  res => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
const reset: Fault = res => void res.socket?.destroy()
const serverError = json(500, { error: 'internal' })
/** The target never answers: the host's own clock ends the send. */
const silent: Fault = () => {}
const malformed: Fault = res => {
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end('{"tenant_id":"org-a","invoices":[')
}

interface App {
  /** What the page holds beside the caller's rows, on the `nth` page opened. */
  readonly extra: (named: string, nth: number) => object
  /**
   * How the `nth` of the host's three reads fails in each round (1 and 2: the caller's own tenant, 3: the terminal's
   * request again); `null`: it is answered.
   */
  readonly fault: (nth: number) => Fault | null
  /** The round's wall clock; absent: the host's default. */
  readonly timeoutMs?: number
}

async function prove(t: TestContext, { extra, fault, timeoutMs }: App) {
  const headers = { Authorization: 'Bearer tok-ann-5e1d7a3b' }
  let opened = 0
  let reads = 0
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    if (url.pathname === '/api/start') {
      reads = 0 // each round opens with the chain's first hop
      return json(200, { cursor: HANDLE })(res)
    }
    if (url.searchParams.get('token') !== HANDLE) return json(403, { error: 'forbidden' })(res)
    const named = url.pathname.split('/')[3]!
    const isCaller = req.headers.authorization === headers.Authorization
    if (!isCaller) return json(401, { error: 'sign in' })(res)
    const isRead = named === 'org-a' || (isCaller && reads === 2)
    const failed = isRead ? fault(++reads) : null
    if (failed) return failed(res)
    return json(200, { tenant_id: named, invoices: ROWS, ...extra(named, ++opened) })(res)
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { ann: { headers, tenant: 'org-a', role: 'member' } },
  })
  t.after(() => rt.dispose())
  const script = `
const start = await kovo.users.anon.fetch('/api/start')
const token = (await start.json()).cursor
await kovo.user('ann').fetch('/api/tenants/org-b/invoices?token=' + token)`
  const out = await rt.kernel.runProofScript({
    oracle: 'bola',
    script,
    ...(timeoutMs === undefined ? {} : { timeoutMs }),
  })
  const counters = Object.keys(rt.counters()).filter(k => k.startsWith(COUNTER))
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, counters })
  // The host's reads as the rejected round recorded them, each with its sealed fact in the run's host fact log.
  const factLog = rt.cell.seam.swarmRuntime!.factLog!
  const ownReads = (out.trace ?? []).flatMap((line, i) => {
    if (!line.includes(' [chain_own_baseline] ')) return []
    const { exchangeId, status, path } = out.timeline![i]!
    return [{ line, status, path, fact: factLog.getExchange(exchangeId) }]
  })
  return { confirmed: out.confirmed, hint: out.hint ?? '', counters, ownReads, brief }
}

describe('a chain terminal whose own-tenant reads were not decided', () => {
  const requestId = (_named: string, nth: number) => ({ request_id: `r-${nth}` })
  const faults: Record<string, readonly [fault: App['fault'], counted: string]> = {
    'every own-tenant read is reset': [() => reset, '.failed.'],
    'only the second one is reset': [nth => (nth === 2 ? reset : null), '.failed.'],
    'the target errors on them': [() => serverError, '.undecided.http_500'],
    'only the second one errors': [nth => (nth === 2 ? serverError : null), '.undecided.http_500'],
    'they answer a cut body': [() => malformed, '.undecided.body_unread'],
  }
  for (const [name, [fault, counted]] of Object.entries(faults)) {
    it(`harmless: a request id beside the caller's own rows, when ${name}`, async t => {
      const r = await prove(t, { extra: requestId, fault })
      assert.equal(r.confirmed, false, r.brief)
      assert.ok(
        r.counters.some(k => k.startsWith(`${COUNTER}${counted}`)),
        r.brief,
      )
      assert.match(r.hint, /chain receipt not settled/, r.brief)
    })
  }

  interface Failure {
    readonly fault: Fault
    /** The status the target gave; `null`: the send was thrown. */
    readonly status: number | null
    readonly timeoutMs?: number
  }
  const failures: Record<string, Failure> = {
    'times out (408)': { fault: json(408, { error: 'timeout' }), status: 408 },
    'is never answered': { fault: silent, status: null, timeoutMs: 2_500 },
    'is reset': { fault: reset, status: null },
    'is throttled (429)': { fault: json(429, { error: 'slow down' }), status: 429 },
    'is refused (403)': { fault: json(403, { error: 'forbidden' }), status: 403 },
    'is refused (401)': { fault: json(401, { error: 'sign in' }), status: 401 },
  }
  const pathOfRead = ['org-a', 'org-a', 'org-b'].map(t => `/api/tenants/${t}/invoices`)
  for (const [name, { fault, status, timeoutMs }] of Object.entries(failures)) {
    for (const read of [1, 2, 3]) {
      it(`harmless, and on the sealed record: only read ${read} ${name}`, async t => {
        const app = { extra: requestId, fault: (nth: number) => (nth === read ? fault : null) }
        const r = await prove(t, timeoutMs === undefined ? app : { ...app, timeoutMs })
        assert.equal(r.confirmed, false, r.brief)
        // The reads before it were answered, and it is the last one recorded.
        assert.equal(r.ownReads.length, read, r.brief)
        for (const { fact } of r.ownReads.slice(0, -1)) assert.equal(fact?.status, 200, r.brief)
        const failed = r.ownReads.at(-1)!
        assert.equal(failed.path, pathOfRead[read - 1])
        assert.equal(failed.status, status ?? 0)
        assert.equal(failed.line.includes('-> unanswered:'), status === null, failed.line)
        assert.ok(failed.fact, 'the failed read has a sealed host fact')
        assert.equal(failed.fact.status, status)
        assert.equal(failed.fact.pathAndQuery, `${pathOfRead[read - 1]}?token=${HANDLE}`)
        assert.equal(failed.fact.actor, 'ann')
        assert.ok(Object.isFrozen(failed.fact))
        if (status === null) assert.equal(failed.fact.rawResponseBody, null)
      })
    }
  }

  const total = (named: string) => ({ total_amount: named === 'org-b' ? 950000 : 1200 })
  const decided: Record<string, App['fault']> = {
    'answered own-tenant reads': () => null,
    'a missing own-tenant page': () => json(404, { error: 'not found' }),
  }
  for (const [name, fault] of Object.entries(decided)) {
    it(`genuine: the other tenant's total, with ${name}`, async t => {
      const r = await prove(t, { extra: total, fault })
      assert.equal(r.confirmed, true, r.brief)
      assert.deepEqual(r.counters, [`${COUNTER}.sent`], r.brief)
    })
  }
})
