/**
 * Rung-1 (<5s, $0, loopback-free fake wire): SDK v2 hop 1c `type_error` slice. A `kovo-run --prove` script the host's
 * static TypeScript check refuses (a `kovo.d.ts` misuse, an unknown realm global, a V8 syntax error) is refused BEFORE
 * Round 1 with zero requests sent, in well under 100 ms warm, and renders as ONE canonical ANSI-free pretty JSON
 * document leading with `status: "type_error"`, `headline`, `at` (`script:<line>:<col>`), an aligned `code_frame`
 * string array and `next`; TypeScript annotations erase in place so `at` is the column of the script as written.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { scriptCodeFrameOf } from '../src/server/verify/coding-prove/prove-ts-typecheck.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { proveReq } from './helpers/prove-render-req.ts'

const ORACLE = 'tenancy_canary'

function hostWithSendCount() {
  const sent = { n: 0 }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'kovo-sdk-v2-desugar',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't2', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => {
      sent.n++
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  return { host, sent }
}

async function typeErrorDoc(script: string) {
  const { host, sent } = hostWithSendCount()
  const out = await host.runProofScript({ oracle: ORACLE, script })
  const req = proveReq(ORACLE, { script, output: 'json' })
  const r = renderProveRun(req, out, new KovoRunRecipeCards())
  assert.equal(sent.n, 0, 'refused before Round 1: zero requests sent')
  assert.equal(out.preflightRefused, true)
  assert.equal(r.exitCode, 2)
  assert.equal(r.confirmed, false)
  assert.equal(r.text, JSON.stringify(JSON.parse(r.text), null, 2), 'canonical pretty JSON')
  assert.equal(r.text.includes('\u001b'), false, 'ANSI-free')
  const text = renderProveRun({ ...req, output: 'text' }, out, new KovoRunRecipeCards()).text
  return { out, doc: JSON.parse(r.text) as Record<string, unknown>, text }
}

describe('kovo-run --prove type_error (SDK v2 hop 1c)', () => {
  it('a kovo.d.ts misuse in an annotated .ts script renders the headline, aligned frame and next', async () => {
    const script = [
      "const id: string = '7'",
      "const r = await kovo.http('bob', `/notes/${id}`, { role: 'probe', csrf: 'never' })",
    ].join('\n')
    const { out, doc, text } = await typeErrorDoc(script)
    // The checker reports the mismatching option at its literal key (`csrf`), the whole token careted.
    const col = script.split('\n')[1]!.indexOf('csrf') + 1
    assert.equal(
      out.typeError?.at,
      `script:2:${col}`,
      'annotation erasure keeps the written column',
    )
    assert.equal(doc['reasonCode'], 'sandbox_api_misuse')
    assert.equal(doc['receiptId'], null, 'no round ran: no receipt')
    assert.ok(
      (doc['why'] as string[]).some(l => /kovo\.d\.ts/.test(l)),
      'the headline is a why: line',
    )
    const frame = [
      `2 | ${script.split('\n')[1]}`,
      `  | ${' '.repeat(col - 1)}${'^'.repeat('csrf'.length)}`,
    ]
    assert.deepEqual(doc['codeFrame'], frame)
    assert.deepEqual(doc['fix'], out.typeError?.next)
    assert.ok((doc['fix'] as unknown[]).length > 0)
    const lines = text.split('\n')
    assert.match(lines[0]!, /^REJECTED \[\w+\] sandbox_api_misuse /)
    assert.deepEqual(
      lines.slice(lines.indexOf('frame:') + 1, lines.indexOf('frame:') + 3),
      frame.map(l => `  ${l}`),
    )
  })

  it('an unknown realm global carets the whole identifier; tab indentation stays aligned', async () => {
    const script =
      "const r = (await kovo.diff({ probe: () => kovo.http('bob', '/x') })).probe\n\tawait setTimeout(1)"
    const { out, doc } = await typeErrorDoc(script)
    assert.equal(doc['reasonCode'], 'preflight_undefined_global')
    assert.equal(out.typeError?.at, 'script:2:8')
    assert.deepEqual(doc['codeFrame'], ['2 | \tawait setTimeout(1)', '  | \t      ^^^^^^^^^^'])
  })

  it('the warm static check refuses in well under 100 ms', async () => {
    const { host } = hostWithSendCount()
    const script = "const n: number = 1\nconst r = await kovo.gett('bob', '/x')"
    await host.runProofScript({ oracle: ORACLE, script })
    const t0 = performance.now()
    const out = await host.runProofScript({ oracle: ORACLE, script })
    const ms = performance.now() - t0
    assert.equal(out.typeError?.at, 'script:2:22')
    checkPerfBudget({ file: import.meta.filename, name: 'warm_type_check', ms, budgetMs: 100 })
  })
})

describe('scriptCodeFrameOf', () => {
  const id = (s: string): string => s
  it('fails closed to a caret-less frame when the sanitizer rewrites the line', () => {
    const frame = scriptCodeFrameOf("kovo.http('a', '/x')", { line: 1, column: 6 }, s => `${s}…`)
    assert.deepEqual(frame, ["1 | kovo.http('a', '/x')…"])
  })
  it('omits the caret past the line end and returns [] for a line outside the script', () => {
    assert.deepEqual(scriptCodeFrameOf('x', { line: 1, column: 5 }, id), ['1 | x'])
    assert.deepEqual(scriptCodeFrameOf('x', { line: 3, column: 1 }, id), [])
  })
  it('pads the gutter to the line number width', () => {
    const script = `${'\n'.repeat(11)}kovo.nope()`
    assert.deepEqual(scriptCodeFrameOf(script, { line: 12, column: 6 }, id), [
      '12 | kovo.nope()',
      '   |      ^^^^',
    ])
  })
})
