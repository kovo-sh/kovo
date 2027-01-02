/**
 * What the host's own page visit counts reaches the run (<5s, no Chromium): the round's real sweep port
 * (`roundRenderSweepOf` -> `scopedRenderSweepPort` -> round browser -> `bindScopedBrowserGrant`) over a real loopback
 * page. Only the Chromium page is stood in for (`helpers/brokered-visit-driver.ts`). A list of page callbacks that was
 * cut is counted with the number left out, so a count that loses its delta on the way is red here too.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'

import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { roundRenderSweepOf } from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { BINDING, browserBinding } from './helpers/brokered-visit-driver.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const NONCE = 'sweep-visit-counts-nonce-0123456789'
/** The counters of the visit itself (the attestor's lists, the page's settling), not of the round around it. */
const VISIT_COUNT = /^scoped_browser\.|\.hydration_/
const CEILING = HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples

/** One sweep visit of a page whose scripts present the nonce `calls` times: the visit, and every count of the run. */
async function sweptCounts(t: TestContext, calls: number) {
  const html = `<main>${`<script>${BINDING}("${NONCE}")</script>`.repeat(calls)}</main>`
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(html)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const send: CodingProveHostOptions['send'] = async (_persona, req) => {
    const res = await fetch(req.url)
    const headers = { 'content-type': 'text/html', 'x-kovo-exchange-id': 'ex-sweep-visit' }
    return { status: res.status, headers, body: await res.text() }
  }
  const counts: [string, number][] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'run-sweep-visit-counts',
    targetOrigin: origin,
    send,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    browserPort: browserBinding(origin)(send),
    onCounter: (name, delta = 1) => void counts.push([name, delta]),
  })
  const noMints = new Set<string>()
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    noMints,
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const sweep = roundRenderSweepOf(core, state)
  assert.ok(sweep.kind === 'bound')
  const visit = await sweep.port.visit({
    persona: 'alice',
    url: `${origin}/notes`,
    timeoutMs: 4_000,
    attestationNonce: NONCE,
    guard: { kind: 'write_seal', requestGuard: openTestWriteSeal().requestGuard },
  })
  assert.ok(visit.kind === 'loaded', JSON.stringify(visit))
  const visitCounts = counts.filter(([name]) => VISIT_COUNT.test(name))
  return { visit, visitCounts: visitCounts.sort(([a], [b]) => a.localeCompare(b)) }
}

describe('the counts of a sweep visit reach the run', () => {
  test('a page that runs the nonce counts one settled page and one attested origin', async t => {
    const { visit, visitCounts } = await sweptCounts(t, 1)
    assert.notEqual(visit.attestation.callback, null)
    assert.deepEqual(visitCounts, [
      ['coding_prove.browser.hydration_quiesced', 1],
      ['scoped_browser.runtime_origin_attested', 1],
    ])
  })

  test('a cut callback list is counted with the number of callbacks left out', async t => {
    const { visitCounts } = await sweptCounts(t, CEILING + 5)
    assert.deepEqual(visitCounts, [
      ['coding_prove.browser.hydration_quiesced', 1],
      ['scoped_browser.attestation_callbacks_truncated', 5],
      ['scoped_browser.runtime_origin_attested', CEILING],
    ])
  })

  test('a page that runs nothing counts only that it settled', async t => {
    const { visit, visitCounts } = await sweptCounts(t, 0)
    assert.equal(visit.attestation.callback, null)
    assert.deepEqual(visitCounts, [['coding_prove.browser.hydration_quiesced', 1]])
  })
})
