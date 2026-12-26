/**
 * Rung-1 (<5s, $0): a `query_differential` round the kernel rejects `false_arm_error` carries how the target answered
 * the rejecting false arms (`false_arm_response`): raw status, folded outcome and recorded body. Real prove host -> live
 * egress -> untouched kernel over a `127.0.0.1` target; the facts never confirm, and no other verdict carries them.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { text } from 'node:stream/consumers'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from '../src/server/verify/coding-prove/prove-io-budgets.ts'
import type {
  FalseArmResponse,
  FalseArmResponseFacts,
} from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { proveReq } from './helpers/prove-render-req.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ROWS = [{ id: 1, label: 'alpha-record' }]
const REFUSAL = { error: 'filter refused' }
const RESOLVER_ERROR = { data: null, errors: [{ message: 'resolver failed' }] }
const LONG = 'x '.repeat(PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
let close: (() => Promise<void>) | null = null

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/**
 * `bound` binds the value; `strict` refuses every predicate (the true arms too). The others answer only the unequal predicate with an error: `<status>`, `long` (a 500 past the line ceiling), `echo` (a
 * 422 repeating the operand).
 */
function rows(variant: string, raw: string, res: ServerResponse): void {
  const parsed = /^(\d+)((?: AND \d+=\d+)*)$/.exec(raw)
  if (variant === 'bound') return sendJson(res, 200, { rows: raw === '1' ? ROWS : [] })
  if (!parsed || (variant === 'strict' && parsed[2] !== '')) return sendJson(res, 422, REFUSAL)
  const holds = [...parsed[2]!.matchAll(/(\d+)=(\d+)/g)].every(([, a, b]) => a === b)
  if (holds) return sendJson(res, 200, { rows: parsed[1] === '1' ? ROWS : [] })
  if (variant === 'long') return sendJson(res, 500, { error: LONG })
  if (variant === 'echo') return sendJson(res, 422, { error: `bad id ${raw}` })
  return sendJson(res, Number(variant), REFUSAL)
}

/** A GraphQL lookup whose resolver fails on the unequal predicate: every answer is a `200`. */
async function graphql(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const sent = JSON.parse(await text(req)) as { variables: { id: string } }
  const holds = [...sent.variables.id.matchAll(/(\d+)=(\d+)/g)].every(([, a, b]) => a === b)
  sendJson(res, 200, holds ? { data: { item: ROWS[0] } } : RESOLVER_ERROR)
}

before(async () => {
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/graphql') return void graphql(req, res)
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

const GRAPHQL_SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const query = 'query Item($id: String!) { item(id: $id) { id label } }';
  const read = id => kovo.http('anonymous', { method: 'POST', url: '/graphql', json: { query, variables: { id } } });
  kovo.bind({ baseline: await read(bp.base) });
  kovo.bind({ trueArm: await read(bp.trueArm) });
  kovo.bind({ falseArm: await read(bp.falseArm) });
`

const run = (variant: string, script = SCRIPT): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    oracle: 'query_differential',
    script,
    args: { base: `/${variant}` },
  })

function factOf(out: ProofScriptOutcome): { readonly kind: string } | null {
  const w = out.rejectionFacts?.witness
  return w && 'fact' in w ? (w.fact as { readonly kind: string } | null) : null
}

function falseArmsOf(out: ProofScriptOutcome): readonly FalseArmResponse[] {
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptId, undefined)
  assert.equal(out.reasonCode, 'false_arm_error', JSON.stringify(out))
  const fact = factOf(out)
  assert.equal(fact?.kind, 'false_arm_response')
  const { arms } = fact as FalseArmResponseFacts
  assert.equal(arms.length, 2, 'both false arms of the six-arm window, never a base or a true arm')
  for (const a of arms) {
    const recorded = out.timeline?.[a.step - 1]
    assert.deepEqual([recorded?.exchangeId, recorded?.status], [a.exchangeId, a.status])
  }
  return arms
}

describe('false_arm_error rejections carry the rejecting arms as recorded', () => {
  for (const [status, outcome] of [
    [400, 'refused'],
    [404, 'not_found'],
    [500, 'error'],
  ] as const)
    it(`a ${status} on the false arms: raw status, folded outcome and body`, async () => {
      for (const a of falseArmsOf(await run(String(status))))
        assert.deepEqual(
          [a.status, a.outcome, a.body],
          [status, outcome, JSON.stringify(REFUSAL)],
        )
    })

  it('a 200 error envelope on the false arms keeps its 200 beside the folded error', async () => {
    for (const a of falseArmsOf(await run('graphql', GRAPHQL_SCRIPT)))
      assert.deepEqual(
        [a.status, a.outcome, a.body],
        [200, 'error', JSON.stringify(RESOLVER_ERROR)],
      )
  })

  it('the verdict text prints the facts', async () => {
    const req = proveReq('query_differential', { script: SCRIPT })
    const verdict = renderProveRun(req, await run('500'), new KovoRunRecipeCards())
    assert.match(verdict.text, /fact false_arm_response arms=.*"status":500,"outcome":"error"/)
  })

  it('a body past the line ceiling is clipped with truncation telemetry', async () => {
    const out = await run('long')
    for (const a of falseArmsOf(out))
      assert.ok(Buffer.byteLength(a.body) <= PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
    assert.equal(out.rejectionFacts?.truncation.truncated, true)
  })

  it('a body echoing the host-minted operand shows its handle, never the plaintext', async () => {
    for (const a of falseArmsOf(await run('echo'))) {
      assert.match(a.body, /bad id/)
      assert.doesNotMatch(a.body, /AND \d+=\d+/)
    }
  })
})

describe('every other verdict is unchanged', () => {
  for (const [variant, mutatedInput] of [
    ['bound', undefined],
    ['strict', 'refused'],
  ] as const)
    it(`the ${variant} twin rejects without false-arm facts`, async () => {
      const out = await run(variant)
      assert.equal(out.confirmed, false)
      assert.notEqual(out.reasonCode, 'false_arm_error')
      assert.notEqual(factOf(out)?.kind, 'false_arm_response')
      assert.equal(out.mutatedInput, mutatedInput)
    })
})
