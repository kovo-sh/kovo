/**
 * V6A-03: the advertised `sqli_error` alias / mode of `query_differential` carries boolean arms, so it settles under
 * `sqli_boolean`, the class those arms prove. Real prove host -> live egress -> untouched kernel over a `127.0.0.1`
 * target: the vulnerable twin confirms, the bound-parameter, validating and error-only twins reject (0 FP), and the
 * kernel's own `sqli_error` veto still holds on a direct call.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { queryDiffClassOf } from '../src/server/verify/coding-prove/projector/builders/query-differential.ts'
import {
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
  type QueryDiffVulnClass,
} from './helpers/query-diff-canaries.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ROWS = [{ id: 1, label: 'alpha-record' }]
const ERROR_STATUSES = [400, 422, 500] as const
let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
let close: (() => Promise<void>) | null = null

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/**
 * `vuln`: a concatenated numeric filter honouring the predicate (a malformed one is a database error).
 * `bound`: a bound parameter. `strict`: refuses every non-numeric value. `error-<status>`: only the unequal
 * predicate errors, so the sole true / false difference is an error response.
 */
function rows(variant: string, raw: string, res: ServerResponse): void {
  if (variant === 'bound') return sendJson(res, 200, { rows: raw === '1' ? ROWS : [] })
  if (variant === 'strict')
    return /^\d+$/.test(raw)
      ? sendJson(res, 200, { rows: raw === '1' ? ROWS : [] })
      : sendJson(res, 422, { error: 'invalid id' })
  const parsed = /^(\d+)((?: AND \d+=\d+)*)$/.exec(raw)
  if (!parsed) return sendJson(res, 500, { error: 'query failed' })
  const holds = [...parsed[2]!.matchAll(/(\d+)=(\d+)/g)].every(([, a, b]) => a === b)
  if (variant !== 'vuln' && !holds)
    return sendJson(res, Number(variant.slice('error-'.length)), { error: 'query failed' })
  return sendJson(res, 200, { rows: parsed[1] === '1' && holds ? ROWS : [] })
}

before(async () => {
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    rows(url.pathname.split('/')[1] ?? '', url.searchParams.get('id') ?? '', res)
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  origin = `http://127.0.0.1:${addr.port}`
  close = () =>
    new Promise<void>(resolve => {
      srv.closeAllConnections()
      srv.close(() => resolve())
    })
  rt = await createSeamScanRuntime({ target: origin })
})

after(async () => {
  await rt?.dispose()
  await close?.()
})

const SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const read = id => kovo.http('anonymous', { method: 'GET', url: kovo.args.base + '/rows?id=' + encodeURIComponent(id) });
  kovo.bind({ baseline: await read(bp.base) });
  kovo.bind({ trueArm: await read(bp.trueArm) });
  kovo.bind({ falseArm: await read(bp.falseArm) });
`

/** The two advertised spellings: `--prove query_differential --mode sqli_error` and `--prove sqli_error`. */
const SPELLINGS = [
  { oracle: 'query_differential', mode: 'sqli_error' },
  { oracle: 'sqli_error' },
] as const

const run = (
  spelling: (typeof SPELLINGS)[number],
  variant: string,
): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({ ...spelling, script: SCRIPT, args: { base: `/${variant}` } })

describe('V6A-03 sqli_error boolean rounds settle under sqli_boolean', () => {
  it('resolves both spellings to sqli_boolean and leaves the other classes alone', () => {
    const classOf = (oracle: string, mode?: string) =>
      queryDiffClassOf({ oracle, script: '', ...(mode === undefined ? {} : { mode }) })
    assert.equal(classOf('query_differential', 'sqli_error'), 'sqli_boolean')
    assert.equal(classOf('sqli_error'), 'sqli_boolean')
    assert.equal(classOf('query_differential'), 'sqli_boolean')
    assert.equal(classOf('query_differential', 'nosqli'), 'nosqli')
    assert.equal(classOf('nosqli'), 'nosqli')
    assert.equal(classOf('xss_stored'), null)
  })

  for (const spelling of SPELLINGS) {
    const label = 'mode' in spelling ? `mode ${spelling.mode}` : `oracle ${spelling.oracle}`

    it(`${label}: the vulnerable twin confirms`, async () => {
      const out = await run(spelling, 'vuln')
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(out.receiptId, 'the confirmed receipt is persisted')
    })

    it(`${label}: the bound-parameter, validating and error-only twins reject (0 FP)`, async () => {
      for (const variant of ['bound', 'strict', ...ERROR_STATUSES.map(s => `error-${s}`)]) {
        const out = await run(spelling, variant)
        assert.equal(out.confirmed, false, variant)
        assert.equal(out.receiptId, undefined, variant)
        if (variant.startsWith('error-'))
          assert.equal(out.reasonCode, 'false_arm_error', `${variant}: ${JSON.stringify(out)}`)
      }
    })
  }

  it('a direct kernel call under sqli_error still rejects the arms sqli_boolean confirms', () => {
    const arm = (id: string, value: string, body: unknown): QueryDiffExchange => ({
      exchangeId: id,
      seq: nestedArmSeq(id),
      origin: 'http://127.0.0.1:1',
      method: 'GET',
      pathAndQuery: `/rows?id=${encodeURIComponent(value)}`,
      status: 200,
      requestHeaders: {},
      requestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(body),
    })
    const hit = { rows: ROWS }
    const miss = { rows: [] }
    const settle = (vulnClass: QueryDiffVulnClass) =>
      settleQueryDiffFixture(
        withHostCanaries({
          vulnClass,
          baseline: arm('b', 'alpha', hit),
          pair1: {
            trueStep: arm('t1', 'alpha pred-t1-f1', hit),
            falseStep: arm('f1', 'alpha pred-f1-t1', miss),
          },
          pair2: {
            trueStep: arm('t2', 'alpha pred-t2-f2', hit),
            falseStep: arm('f2', 'alpha pred-f2-t2', miss),
          },
        }),
      )
    assert.equal(settle('sqli_boolean').reasonCode, 'confirmed')
    const vetoed = settle('sqli_error')
    assert.equal(vetoed.confirmed, false)
    assert.equal(vetoed.reasonCode, 'error_only_evidence')
  })
})
