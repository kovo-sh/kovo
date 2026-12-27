/**
 * Prove-host `compute_expr` operand-slot templates (<5s, real loopback wire): `kovo.mint('mathChallenge', { template })`
 * lets non-infix expression syntaxes (helper / filter / prefix calls) carry host-minted factors.
 *
 * - The host mints both factors, owns `expected = a * b`, and substitutes them into the caller's `{a}` / `{b}` slots;
 *   a host-minted challenge B (same-exchange replay and stored replay) reuses challenge A's template.
 * - A template missing a slot, repeating a slot, mixed with delimiters, or not a string fails closed as sandbox misuse.
 * - `0` FP: a twin that echoes the substituted template verbatim never confirms.
 * - The `algebraic_eval` round (P2-2D-4a1) needs a template whose wrapper adds code syntax and whose operand separator
 *   is printable ASCII (space / tab admitted): a calculator-grammar wrapper (`ratio({a}, 1, {b})`), a control byte in
 *   the separator, and a benign calculator whose separator twin also evaluates are pinned as kernel refusals.
 * - No template: the default delimited `a*b` shape is unchanged.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { mintMathChallenge } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => unknown> = []
after(async () => {
  for (const d of disposers.splice(0)) await d()
})

async function startLoopback(
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
): Promise<string> {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

const product = (_m: string, a: string, b: string): string => String(BigInt(a) * BigInt(b))
/**
 * A toy non-infix evaluator: prefix helper `ratio(a, 1, b)` and filter `calc(a | times:b)` both yield `a * b`, bare or
 * inside a `{%...%}` / `{{...}}` tag (the tags add code syntax; one whitespace byte around the operands is optional).
 */
const evaluate = (text: string): string =>
  text
    .replace(/\{%(ratio\(\d+,\s?1,\s?\d+\))%\}/g, (_m, call: string) => call)
    .replace(/\{\{(calc\(\d+\s?\|\s?times:\d+\))\}\}/g, (_m, call: string) => call)
    .replace(/ratio\((\d+),\s?1,\s?(\d+)\)/g, product)
    .replace(/calc\((\d+)\s?\|\s?times:(\d+)\)/g, product)
/** A benign calculator: evaluates the bare operand list wherever it occurs (wrapper or not): no code evaluation. */
const calculate = (text: string): string =>
  text.replace(/(\d+),\s?1,\s?(\d+)/g, (_m, a: string, b: string) => product(_m, a, b))

/** Code-syntax templates the `algebraic_eval` round can witness (`{%` / `{{` wrappers; space / tab separators). */
const CODE_TEMPLATES = [
  '{%ratio({a},1,{b})%}',
  '{{calc({a}|times:{b})}}',
  '{%ratio({a}, 1, {b})%}',
  '{%ratio({a},\t1,\t{b})%}',
  '{{calc({a} | times:{b})}}',
]

const core = {
  runId: 'run_math_template',
  catalog: DEFAULT_PROVE_DIALECTS_CATALOG,
} as unknown as ProveHostCore
const roundState = (): RoundState =>
  ({
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    mathChallenges: [],
  }) as unknown as RoundState

describe('mintMathChallenge operand-slot template', () => {
  it('substitutes host factors into the template and keeps the default a*b shape without one', () => {
    const state = roundState()
    const used = new Set<string>()
    const t = mintMathChallenge(core, state, used, { template: 'ratio({a}, 1, {b})' })
    const [a, b] = t.factors
    assert.equal(t.expr, `ratio(${a}, 1, ${b})`)
    assert.equal(t.expected, String(BigInt(a) * BigInt(b)))
    assert.equal(t.template, 'ratio({a}, 1, {b})')
    const sibling = mintMathChallenge(core, state, used, { template: t.template })
    assert.notDeepEqual(sibling.factors, t.factors)
    assert.equal(sibling.expr, `ratio(${sibling.factors[0]}, 1, ${sibling.factors[1]})`)
    const plain = mintMathChallenge(core, state, used)
    assert.equal(plain.template, null)
    assert.equal(plain.expr, `{{${plain.factors[0]}*${plain.factors[1]}}}`)
  })
})

describe('compute_expr template slots over the wire', () => {
  it('confirms prefix + filter templates (host-minted B reuses the template); 0 FP on raw echo', async () => {
    const origin = await startLoopback((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const v = url.searchParams.get('v') ?? ''
      res.writeHead(200, { 'content-type': 'text/plain' })
      const app = { '/eval': evaluate, '/calc': calculate }[url.pathname] ?? ((t: string) => t)
      res.end(`out:${app(v)}`)
    })
    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())
    const run = (path: string, template: string, twoChallenges: boolean) =>
      rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'ssti',
        script: `
          const m = kovo.mint('mathChallenge', { template: ${JSON.stringify(template)} })
          await kovo.user('anonymous').fetch('${path}?v=' + encodeURIComponent(m.benign))
          await kovo.user('anonymous').fetch('${path}?v=' + encodeURIComponent(m.expr))
          ${
            twoChallenges
              ? `const n = kovo.mint('mathChallenge', { template: ${JSON.stringify(template)} })
                 await kovo.user('anonymous').fetch('${path}?v=' + encodeURIComponent(n.expr))`
              : ''
          }
        `,
      })
    for (const template of CODE_TEMPLATES) {
      for (const two of [false, true]) {
        const ok = await run('/eval', template, two)
        assert.equal(ok.confirmed, true, `${template} two=${two}: ${JSON.stringify(ok)}`)
        const echo = await run('/echo', template, two)
        assert.equal(echo.confirmed, false, `${template} echo two=${two}: ${JSON.stringify(echo)}`)
      }
    }
    // Kernel refusals: a bare calculator call adds no code syntax (spaced or not); a control byte (`\n` / `\r` / NUL)
    // in the separator is never printable even when the app evaluates it; a benign calculator that evaluates the bare
    // separator twin is app arithmetic, never template evaluation (0 FP).
    const refusals: ReadonlyArray<readonly [string, string, RegExp]> = [
      ['/eval', 'ratio({a}, 1, {b})', /^algebraic_eval adds_no_code_syntax\b/],
      ['/eval', 'ratio({a},\t1,\t{b})', /^algebraic_eval adds_no_code_syntax\b/],
      ['/eval', 'ratio({a},1,{b})', /^algebraic_eval adds_no_code_syntax\b/],
      ['/eval', '{%ratio({a},\n1,\n{b})%}', /^algebraic_eval separator_not_printable\b/],
      ['/eval', '{%ratio({a},\r1,\r{b})%}', /^algebraic_eval separator_not_printable\b/],
      ['/eval', '{%ratio({a},\u00001,{b})%}', /^algebraic_eval separator_not_printable\b/],
      ['/calc', '{%ratio({a}, 1, {b})%}', /^algebraic_eval separator_twin_evaluated\b/],
      ['/calc', '{%ratio({a},\t1,\t{b})%}', /^algebraic_eval separator_twin_evaluated\b/],
    ]
    for (const [path, template, hint] of refusals) {
      const out = await run(path, template, true)
      assert.equal(out.confirmed, false, `${path} ${template}: ${JSON.stringify(out)}`)
      assert.match(out.hint ?? '', hint, `${path} ${template}: ${JSON.stringify(out)}`)
    }
  })

  it('stored mode: a host-minted stored challenge B reuses the template', async () => {
    const notes = new Map<string, string>()
    const origin = await startLoopback((req, body, res) => {
      const [, board, action] = new URL(req.url ?? '/', 'http://localhost').pathname.split('/')
      if (req.method === 'POST' && board && action === 'note') {
        notes.set(board, body)
        res.writeHead(201, { 'content-type': 'text/plain' }).end('saved')
        return
      }
      const note = notes.get(board ?? '') ?? 'empty'
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`note:${board === 'eval' ? evaluate(note) : note}`)
    })
    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())
    const run = (board: string) =>
      rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'stored',
        script: `
          const m = kovo.mint('mathChallenge', { template: '{{calc({a}|times:{b})}}' })
          kovo.bind({ afterRead: await kovo.user('anonymous').fetch('/${board}/render') })
          await kovo.user('anonymous').fetch('/${board}/note', { method: 'POST', body: m.benign })
          kovo.bind({ afterRead: await kovo.user('anonymous').fetch('/${board}/render') })
          await kovo.user('anonymous').fetch('/${board}/note', { method: 'POST', body: m.expr })
          kovo.bind({ afterRead: await kovo.user('anonymous').fetch('/${board}/render') })
        `,
      })
    const ok = await run('eval')
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    const verbatim = await run('plain')
    assert.equal(verbatim.confirmed, false, JSON.stringify(verbatim))
  })

  it('fails closed as sandbox misuse on a malformed template', async () => {
    const origin = await startLoopback((_req, _body, res) => res.writeHead(200).end('ok'))
    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())
    for (const opts of [
      "{ template: 'mul({a}, 7)' }",
      "{ template: 'mul(3, {b})' }",
      "{ template: 'mul({a}, {b}, {a})' }",
      '{ template: 42 }',
      "{ template: 'mul({a}, {b})', openDelim: '{{' }",
    ]) {
      const out = await rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'ssti',
        script: `
          const m = kovo.mint('mathChallenge', ${opts})
          await kovo.user('anonymous').fetch('/x?v=' + encodeURIComponent(m.expr))
        `,
      })
      assert.equal(out.confirmed, false, opts)
      assert.match(JSON.stringify(out), /sandbox_api_misuse/, `${opts}: ${JSON.stringify(out)}`)
      assert.match(JSON.stringify(out), /mathChallenge/, opts)
    }
  })
})
