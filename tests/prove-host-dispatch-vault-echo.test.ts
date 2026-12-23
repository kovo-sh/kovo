/**
 * Rung-1 (<5s, $0) seam pin for `recordPreparedExchange` (pmr-4eb5021e76e4): a hop that carried a host-substituted
 * `user.secret()` vault value (`secrets.kind === 'carried'`) records the LABELED request form AND masks every
 * echo of the substituted value out of the recorded response headers, body and parsed JSON, so neither the round
 * ledger (`state.exchanges`) nor the script-visible frame ever holds the plaintext. A hop with no substitution keeps
 * its response byte-exact. A hop carrying a mint handle of another round (stale) is refused with zero hops sent, while
 * this round's own handle resolves to its plaintext on the wire.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  ProveSandboxApiMisuseError,
  type ProveHttpRequest,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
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
    secrets: {
      kind: 'carried' as const,
      factorPersonas: [],
      carriesFactor: false,
      draw: () => ({
        headers: plain.resolvedHeaders,
        body: JSON.stringify({ password: VAULT_VALUE }),
        secrets: {
          kind: 'substituted' as const,
          labeledHeaders: plain.resolvedHeaders,
          labeledBody,
          slots: 1,
          masks: [{ placeholder: LABEL, value: VAULT_VALUE }],
        },
      }),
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

/** A real host mint of `h`'s round. */
function mintIn(h: ReturnType<typeof harness>): string {
  const handle = roundMintApi(h.core, h.state, new Set(), 'read')('victimCanary')
  assert.ok(typeof handle === 'string')
  return handle
}

/** One request per carrier of `handle`. */
const carriersOf = (handle: string): ReadonlyArray<readonly [string, ProveHttpRequest]> => [
  ['url', { url: `/api/notes/${handle}` }],
  ['header', { url: '/api/notes', headers: { 'x-note': handle } }],
  ['json body', { url: '/api/notes', method: 'POST', json: { title: handle } }],
  ['text body', { url: '/api/notes', method: 'POST', body: `title=${handle}` }],
  [
    'multipart body',
    { url: '/api/notes', method: 'POST', multipartParts: [{ name: 'title', value: handle }] },
  ],
]

test('a stale mint handle (minted by another round) is refused on every carrier with zero hops sent', async () => {
  const stale = mintIn(harness())
  for (const [carrier, req] of carriersOf(stale)) {
    const h = harness()
    mintIn(h)
    await assert.rejects(
      prepareExchange(h.core, h.state, 'alice', req, false),
      (e: unknown) =>
        e instanceof ProveSandboxApiMisuseError &&
        e.reasonCode === 'sandbox_api_misuse' &&
        e.message.includes(stale) &&
        /never minted/.test(e.message),
      carrier,
    )
    assert.equal(h.wireBodies.length, 0, carrier)
    assert.equal(h.state.exchanges.length, 0, carrier)
  }
})

test("clean twin: the round's own handle passes on every carrier and resolves on the wire", async () => {
  const h = harness()
  const live = mintIn(h)
  const plaintext = h.state.mints.get(live)!.plaintext
  for (const [carrier, req] of carriersOf(live)) {
    const prepared = await prepareExchange(h.core, h.state, 'alice', req, false)
    assert.deepEqual([...prepared.usedHandles], [live], carrier)
  }
  const [, json] = carriersOf(live)[2]!
  await dispatchPreparedExchange(
    h.core,
    h.state,
    await prepareExchange(h.core, h.state, 'alice', json, false),
  )
  assert.deepEqual(h.wireBodies, [JSON.stringify({ title: plaintext })])
})
