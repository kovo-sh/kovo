/**
 * Rung-1 (<5s, zero LLM) guard: a rejected `compute_expr` round names the exact `algebraic_eval` leaf cause and what the
 * script can change about it. Every round runs through the real prove host and the untouched kernel; the same evaluating
 * app confirms once the script follows the guidance, and no rejected round ever confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://app-a.fixture.invalid'
const EXPR = /\{\{(\d+)\*(\d+)\}\}/g

interface Scenario {
  readonly evaluates: boolean
  /** Status of a request that carries no challenge operands (the benign control). */
  readonly controlStatus: number
  /** Script text appended to the handle in the slot. */
  readonly suffix: string
  readonly stored?: boolean
}

async function prove({ evaluates, controlStatus, suffix, stored = false }: Scenario) {
  let saved = ''
  const page = (value: string) => ({
    status: /\d+\*\d+/.test(value) || value === '' ? 200 : controlStatus,
    headers: { 'content-type': 'text/html' },
    body: evaluates
      ? `<p>${value.replace(EXPR, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))}</p>`
      : `<p>${value}</p>`,
  })
  const send = (_persona: string, req: RuntimeHttpRequest) => {
    const url = new URL(req.url)
    const value = url.searchParams.get('q') ?? ''
    if (url.pathname === '/render') return Promise.resolve(page(saved))
    if (url.pathname !== '/store') return Promise.resolve(page(value))
    saved = value
    return Promise.resolve({ status: 200, headers: {}, body: 'saved' })
  }
  const slot = (handle: string): string =>
    `'?q=' + encodeURIComponent(${handle} + ${JSON.stringify(suffix)})`
  const get = (url: string): string =>
    `await kovo.http('anonymous', { method: 'GET', url: ${url} });`
  const steps = stored
    ? [
        get(`'/render'`),
        get(`'/store' + ${slot('m.benign')}`),
        get(`'/render'`),
        get(`'/store' + ${slot('m.expr')}`),
        get(`'/render'`),
      ]
    : [get(`'/hello' + ${slot('m.benign')}`), get(`'/hello' + ${slot('m.expr')}`)]
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-compute-expr-leaf-causes',
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN],
    personas: [],
    send,
  }).runProofScript({
    oracle: 'compute_expr',
    mode: stored ? 'stored' : 'ssti',
    script: [`const m = kovo.mint('mathChallenge');`, ...steps].join('\n'),
  })
}

const SERVED = { evaluates: true, controlStatus: 200, suffix: '' } as const

async function rejectedHint(scenario: Scenario): Promise<string> {
  const out = await prove(scenario)
  assert.ok(!out.confirmed, JSON.stringify(out))
  assert.equal(out.reasonCode, 'causal_boundary_uncontrolled')
  return out.hint ?? ''
}

describe('compute_expr rejections name the algebraic_eval leaf cause', () => {
  test('separator_twin_framed: unframed-input guidance and the blind_exec_sentinel route', async () => {
    const hint = await rejectedHint({ ...SERVED, suffix: ' tail' })
    assert.match(hint, /^algebraic_eval separator_twin_framed;/)
    assert.match(hint, /Slot query:q holds 0 characters before and 5 after m\.expr/)
    assert.match(hint, /Send m\.expr unframed, as the whole decoded value/)
    assert.match(hint, /not reflect the unframed result, use oracle blind_exec_sentinel/)
  })

  test('control_not_ok: the benign control outcome and its observed status', async () => {
    const hint = await rejectedHint({ ...SERVED, controlStatus: 500 })
    assert.match(hint, /^algebraic_eval control_not_ok;/)
    assert.match(
      hint,
      /host-minted benign control \(m\.benign\) response did not return an OK outcome \(HTTP 500, refused\)/,
    )
    assert.doesNotMatch(hint, /blind_exec_sentinel/)
  })

  test('control_not_ok on a stored round cites the render read, not the accepted store', async () => {
    const hint = await rejectedHint({ ...SERVED, controlStatus: 500, stored: true })
    assert.match(hint, /^algebraic_eval control_not_ok;/)
    assert.match(hint, /\(HTTP 500, refused on its render read\)/)
  })

  test('tp: the unframed round with a served control confirms on the same app', async () => {
    for (const stored of [false, true])
      assert.equal((await prove({ ...SERVED, stored })).confirmed, true)
  })

  test('0 fp: a non-evaluating app stays rejected, and other leaves carry no leaf guidance', async () => {
    const echo = await prove({ ...SERVED, evaluates: false })
    assert.ok(!echo.confirmed)
    assert.match(echo.hint ?? '', /^algebraic_eval challenge_unsolved/)
    assert.doesNotMatch(echo.hint ?? '', /unframed|benign control/)
    for (const over of [{ suffix: ' tail' }, { controlStatus: 500 }])
      assert.equal((await prove({ ...SERVED, evaluates: false, ...over })).confirmed, false)
  })
})
