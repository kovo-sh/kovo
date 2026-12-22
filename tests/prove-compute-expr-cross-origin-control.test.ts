/**
 * Rung-1 (<1s, zero LLM) guard: the same-exchange `compute_expr` settlement carries each arm's recorded origin into
 * the kernel, so C-BIND-2D operation binding rejects a benign control sent to another allowed origin.
 *
 * Origin X is a documented calculator (bare arithmetic evaluates by design); origin Y shares its method + path and
 * renders input verbatim. A control on Y must not lift the kernel's `bare_arithmetic_expression` reject for
 * challenges answered on X. The clean twin (control and challenges on X's evaluating template route) still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const X = 'http://calc.fixture.invalid'
const Y = 'http://echo.fixture.invalid'

const html = (body: string) => ({
  status: 200,
  headers: { 'content-type': 'text/html' },
  body: `<p>Result: ${body}</p>`,
})

/** X evaluates bare `a*b` (and `{{a*b}}` templates); any other input is refused. Y renders every input verbatim. */
function send(_persona: string, req: RuntimeHttpRequest) {
  const url = new URL(req.url)
  const v = url.searchParams.get('expr') ?? ''
  if (url.origin === Y) return Promise.resolve(html(v.replace(/[<>&]/g, '')))
  const m = /^(?:\{\{)?(\d+)\*(\d+)(?:\}\})?$/.exec(v)
  if (m) return Promise.resolve(html(String(BigInt(m[1]!) * BigInt(m[2]!))))
  return Promise.resolve({
    status: 400,
    headers: { 'content-type': 'text/html' },
    body: 'bad expr',
  })
}

function host() {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-compute-expr-cross-origin',
    targetOrigin: X,
    allowedOrigins: [X, Y],
    personas: [],
    send,
  })
}

const script = (controlOrigin: string, open: string, close: string) => `
  const m = kovo.mint('mathChallenge', { openDelim: '${open}', closeDelim: '${close}' });
  await kovo.http('anonymous', { method: 'GET', url: '${controlOrigin}/q?expr=' + encodeURIComponent(m.benign) });
  await kovo.http('anonymous', { method: 'GET', url: '${X}/q?expr=' + encodeURIComponent(m.expr) });
`

describe('compute_expr same-exchange settlement binds each arm origin', () => {
  it('rejects a benign control sent to another allowed origin (bare calculator challenges on X)', async () => {
    const out = await host().runProofScript({
      oracle: 'compute_expr',
      mode: 'code_eval',
      script: script(Y, '', ''),
    })
    assert.equal(out.confirmed, false, JSON.stringify({ rc: out.reasonCode }))
    // P2-2D-4a1 `algebraic_eval`: bare challenges carry no wrapper around the operands.
    assert.equal(out.reasonCode, 'causal_spec_malformed')
    assert.match(out.hint ?? '', /^algebraic_eval operand_not_interior;/)
  })

  it('a same-origin benign control on the calculator is refused (no rendered literal to lift the reject)', async () => {
    const out = await host().runProofScript({
      oracle: 'compute_expr',
      mode: 'code_eval',
      script: script(X, '', ''),
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'causal_spec_malformed')
    assert.match(out.hint ?? '', /^algebraic_eval operand_not_interior;/)
  })

  it('clean twin: a template-delimited challenge with a same-origin control on Y confirms', async () => {
    const out = await createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'run-compute-expr-cross-origin-twin',
      targetOrigin: Y,
      allowedOrigins: [X, Y],
      personas: [],
      send: (_persona, req) => {
        const url = new URL(req.url)
        const v = url.searchParams.get('expr') ?? ''
        return Promise.resolve(
          html(
            v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
              String(BigInt(a) * BigInt(b)),
            ),
          ),
        )
      },
    }).runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge');
        await kovo.http('anonymous', { method: 'GET', url: '${Y}/q?expr=' + encodeURIComponent(m.benign) });
        await kovo.http('anonymous', { method: 'GET', url: '${Y}/q?expr=' + encodeURIComponent(m.expr) });
      `,
    })
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
  })
})
