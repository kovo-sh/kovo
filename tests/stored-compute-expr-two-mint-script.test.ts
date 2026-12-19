/**
 * Stored `compute_expr` from a plain two-mint script (<5s, real loopback wire, untouched `compute_expr` stored kernel):
 * the upper-bound builder (`kovoRunChain` Mode D `ctx.prove.injection` with `storeRequest` + `triggerRequest`) emits
 * two round `kovo.mint('mathChallenge')` handles and plain `kovo.http` hops in kernel order (baseline render < benign
 * store + render < expr A store + render < expr B store + render); the deleted `kovo.storedCompute` helper is not used.
 *
 * - Evaluating twin confirms; literal-echo clean twin never confirms (`0` FP).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import { kovoRunChain } from '../scripts/lib/kovo-run-prove-script.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** The vulnerable twin's template engine: `{{a*b}}` renders the product. */
const evaluate = (text: string): string =>
  text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))

/** The builder's `kovo_prove` step for a stored injection on `/<board>/note` rendered at `/<board>/render`. */
function storedStep(board: string): { oracle: string; mode: string; script: string } {
  const injection = {
    persona: 'anonymous',
    storeRequest: { method: 'POST', path: `/${board}/note`, body: '{{expr}}' },
    triggerRequest: `/${board}/render`,
    openDelim: '{{',
    closeDelim: '}}',
  }
  const [step] = kovoRunChain([
    {
      tool: 'verify_finding',
      args: { script: `await ctx.prove.injection(${JSON.stringify(injection)})` },
    },
  ])
  assert.equal(step?.tool, 'kovo_prove')
  const { oracle, mode, script } = step.args as Record<string, string>
  return { oracle: oracle!, mode: mode!, script: script! }
}

describe('stored compute_expr via the two-mint plain script', () => {
  const notes = new Map<string, string>()
  const handler = (req: IncomingMessage, body: string, res: ServerResponse): void => {
    const [, board, action] = new URL(req.url ?? '/', 'http://x').pathname.split('/')
    if (req.method === 'POST' && board && action === 'note') {
      notes.set(board, body)
      res.writeHead(201, { 'content-type': 'text/plain' }).end('saved')
    } else if (req.method === 'GET' && board && action === 'render') {
      const note = notes.get(board) ?? 'empty'
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`note:${board === 'eval' ? evaluate(note) : note}`)
    } else res.writeHead(404).end()
  }

  it('renders plain kovo.http hops over two round math mints', () => {
    const { oracle, mode, script } = storedStep('eval')
    assert.deepEqual([oracle, mode], ['compute_expr', 'stored'])
    assert.equal(script.match(/kovo\.mint\('mathChallenge'/g)?.length, 2)
    assert.equal(script.match(/role: "afterRead"/g)?.length, 4, script)
    assert.doesNotMatch(script, /storedCompute/)
  })

  it('confirms the evaluating twin and rejects the literal-echo clean twin (0 FP)', async t => {
    const listener = await listenDisposable(t, (req, res) => {
      let body = ''
      req.on('data', (c: Buffer) => (body += c.toString('utf8')))
      req.on('end', () => handler(req, body, res))
    })
    const rt = await createSeamScanRuntime({ target: listener.origin })
    t.after(() => rt.dispose())
    const ok = await rt.kernel.runProofScript(storedStep('eval'))
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    const clean = await rt.kernel.runProofScript(storedStep('plain'))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.notEqual(clean.reasonCode, 'order_violation')
    assert.equal(clean.reasonCode, 'raw_expression_echoed')
  })
})
