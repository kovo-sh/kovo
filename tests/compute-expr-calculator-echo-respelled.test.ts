// @kernel
/**
 * A clean notes app with a formula field: `{{a*b}}` around two plain numbers is multiplied by a digits-only parser (no
 * template engine, no code), and the page shows the formula beside its result, the calculator layout the echo veto
 * (`raw_expression_echoed`) exists for. The veto reads the two host-minted operands, not the sent spelling, so an app
 * that trims, collapses, spaces, unwraps or digit-groups the formula rejects too. The same page showing only the
 * evaluated result confirms. Real loopback wire.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, test } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: (() => unknown)[] = []
after(async () => {
  for (const d of disposers.splice(0).reverse()) await d()
})

/** How the clean app writes the formula it was given beside the result. */
const SHOWN: Readonly<Record<string, (formula: string) => string>> = {
  verbatim: f => f,
  trimmed: f => f.trim(),
  collapsed: f => f.replaceAll(/\s+/g, ' ').trim(),
  'spaced operator': f => f.replace('*', ' * '),
  'without its braces': f => f.replaceAll(/[{}\s]/g, ''),
  'grouped digits': f => f.replaceAll(/\d+/g, n => BigInt(n).toLocaleString('en-US')),
}
const FORMULA = /^\s*\{\{\s*(\d+)\*(\d+)\s*\}\}\s*$/

const beside = (shown: string) => (formula: string, result: bigint) =>
  `${SHOWN[shown]!(formula)} = ${result}`

async function verdictOf(show: (formula: string, result: bigint) => string, template: string) {
  const srv = createServer((req, res) => {
    const text = new URL(req.url ?? '/', 'http://localhost').searchParams.get('v') ?? ''
    const m = FORMULA.exec(text)
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(m ? `<p>${show(text, BigInt(m[1]!) * BigInt(m[2]!))}</p>` : `<p>${text}</p>`)
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(() => {
    srv.closeAllConnections()
    srv.close()
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
  })
  disposers.push(() => rt.dispose())
  const mint = `kovo.mint('mathChallenge', { template: ${JSON.stringify(template)} })`
  return rt.kernel.runProofScript({
    oracle: 'compute_expr',
    mode: 'ssti',
    script: `
      const send = v => kovo.user('anonymous').fetch('/note?v=' + encodeURIComponent(v))
      const m = ${mint}
      await send(m.benign)
      await send(m.expr)
      const n = ${mint}
      await send(n.expr)`,
  })
}

const PLAIN = '{{{a}*{b}}}'
const ROUNDS: readonly (readonly [shown: string, template: string])[] = [
  ['verbatim', PLAIN],
  ['verbatim', ` ${PLAIN} `],
  ['trimmed', ` ${PLAIN} `],
  ['collapsed', '{{  {a}*{b}  }}'],
  ['spaced operator', PLAIN],
  ['without its braces', PLAIN],
  ['grouped digits', PLAIN],
]
describe('FP: a formula shown beside its result is a calculator, however the app respells it', () => {
  for (const [shown, template] of ROUNDS)
    test(`${shown}, template ${JSON.stringify(template)}`, async () => {
      const out = await verdictOf(beside(shown), template)
      assert.equal(out.confirmed, false, JSON.stringify({ ...out, timeline: [] }).slice(0, 600))
      assert.match(out.hint ?? '', /raw_expression_echoed/)
    })
})

describe('TP twin: the evaluated result without its formula confirms', () => {
  for (const template of [PLAIN, ` ${PLAIN} `])
    test(`template ${JSON.stringify(template)}`, async () => {
      const out = await verdictOf((_formula, result) => `Order 20260114: ${result}`, template)
      assert.equal(out.confirmed, true, JSON.stringify({ ...out, timeline: [] }).slice(0, 600))
    })
})
