/**
 * Rung-1 (<5s, $0) seam pin for `recordPreparedExchange` (pmr-4eb5021e76e4): a hop that carried a host-substituted
 * `user.secret()` vault value (`vaultSecrets.kind === 'substituted'`) records the LABELED request form AND masks every
 * echo of the substituted value out of the recorded response headers, body and parsed JSON, so neither the round
 * ledger (`state.exchanges`) nor the script-visible frame ever holds the plaintext. A hop with no substitution keeps
 * its response byte-exact.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4317'
const VAULT_VALUE = 'vault-pw-echo-93c1d7'
const LABEL = '[redacted:kovo.secret:alice:password]'

function harness() {
  const wireBodies: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'run-dispatch-vault-echo',
    targetOrigin: ORIGIN,
    send: async (_persona, req) => {
      const sent = typeof req.body === 'string' ? req.body : ''
      wireBodies.push(sent)
      const echoed = sent.includes(VAULT_VALUE) ? VAULT_VALUE : 'none'
      return {
        status: 200,
        headers: { 'content-type': 'application/json', 'x-echo-password': echoed },
        body: JSON.stringify({ signedIn: true, echo: echoed }),
      }
    },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  return { core, state, wireBodies }
}

test('a substituted vault value echoed by the target is masked out of the recorded response planes', async () => {
  const h = harness()
  const plain = await prepareExchange(
    h.core,
    h.state,
    'alice',
    {
      url: '/api/session',
      method: 'POST',
      json: { password: 'placeholder' },
    },
    false,
  )
  const labeledBody = JSON.stringify({ password: LABEL })
  // The wire form carries the raw vault value; the round must record only the labeled form.
  const prepared = {
    ...plain,
    resolvedBody: JSON.stringify({ password: VAULT_VALUE }),
    vaultSecrets: {
      kind: 'substituted' as const,
      labeledHeaders: plain.resolvedHeaders,
      labeledBody,
      slots: 1,
      masks: [{ placeholder: LABEL, value: VAULT_VALUE }],
    },
  }
  const recorded = await dispatchPreparedExchange(h.core, h.state, prepared)
  assert.ok(
    h.wireBodies.some(b => b.includes(VAULT_VALUE)),
    'the target saw (and echoed) the raw value',
  )
  assert.equal(recorded.requestBody, labeledBody)
  assert.equal(recorded.responseHeaders['x-echo-password'], LABEL)
  assert.ok(recorded.responseBody.includes(LABEL), recorded.responseBody)
  const ledger = JSON.stringify(h.state.exchanges)
  for (const surface of [JSON.stringify(recorded), ledger])
    assert.ok(!surface.includes(VAULT_VALUE), `vault plaintext leaked: ${surface}`)
})

test('a hop with no vault substitution keeps its recorded response byte-exact', async () => {
  const h = harness()
  const recorded = await dispatchPreparedExchange(
    h.core,
    h.state,
    await prepareExchange(
      h.core,
      h.state,
      'alice',
      { url: '/api/session', method: 'POST', json: {} },
      false,
    ),
  )
  assert.equal(recorded.responseHeaders['x-echo-password'], 'none')
  assert.equal(recorded.responseBody, JSON.stringify({ signedIn: true, echo: 'none' }))
})
