/**
 * Rung 1 (<5s, `$0`, loopback only): the one failure of a proof round's script phase, for each order in which a script
 * failure, a write after the probe and a page write the host withheld can meet, and for each way the read of a hostile
 * thrown value can end. Real prove host and round sandbox; Chromium and the lab's checkout are the scripted edges.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { refusedAtS0 } from './helpers/forkable-at-s0.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  sessionEndingRoundsOver,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'

const RUN = 'script-phase-end'
const ADMIN_ID = '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01'
const BOB_ID = '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02'
const LATE_WRITE = 'coding_prove.round1.post_probe_mutation_before_settlement'
const UNREGISTERED = 'coding_prove.misuse_code_unregistered'
const READ_TIMEOUT = 'coding_prove.failure_reason_read_timeout'
const PARKED = 'coding_prove.halted_call_parked'

/** One round of `script` whose pages each try to write bob's own account, which the host withholds. */
async function round(t: TestContext, script: string) {
  const sent: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    sent.push(`${req.method} ${req.url}`)
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify({ id: 'n-1' }))
  })
  const custody = new PersonaAuthCustody()
  for (const [handle, id] of [
    ['admin', ADMIN_ID],
    ['bob', BOB_ID],
  ] as const)
    custody.selfPrincipals.observe(
      {
        ...{ runKey: RUN, handle, origin },
        ...{ pathAndQuery: '/api/me', method: 'GET', status: 200 },
      },
      { body: JSON.stringify({ id }), mediaType: 'application/json' },
      { event: () => assert.fail('no truncation') },
    )
  const unused = () => Promise.reject(new Error('unused'))
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({
      ...{ visitPage: unused, runSession: unused },
      openLivePage: async (_persona, { requestGuard }) => {
        assert.ok(requestGuard.kind === 'admitted')
        await requestGuard.admit({ method: 'PATCH', url: `${origin}/api/users/${BOB_ID}` })
        return assert.fail('the host withholds the write')
      },
    }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: { kind: 'unavailable', reason: 'test_unused' },
  }
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    browserPort,
    forkUniverse: {
      kind: 'bound',
      port: {
        forkability: refusedAtS0('not_started'),
        fork: async () => ({ kind: 'unavailable', reason: 'not_started' }),
      },
    },
    sessionEndingRounds: sessionEndingRoundsOver(custody, RUN),
    runId: RUN,
    targetOrigin: origin,
    personas: attestedPersonas([
      testProvePersona('admin', 'tenant-a', 'admin'),
      testProvePersona('bob', 'tenant-a'),
    ]),
    onCounter: name => void counters.push(name),
    send: async (_persona, req, signal) => {
      const res = await fetch(req.url, { method: req.method ?? 'GET', signal })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  })
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script, timeoutMs: 400 })
  const count = (name: string) => counters.filter(c => c === name).length
  return { out, text: JSON.stringify(out), sent, counters, count }
}

const PROBE = `const url = '/api/notes/n-1'
  await kovo.probe(() => kovo.user('bob').fetch(url, { method: 'PUT', json: { a: 1 } }))`
const WRITE = `await kovo.user('admin').fetch(url, { method: 'PUT', json: { a: 0 } })`
const WITHHELD = `await kovo.user('bob').newPage().catch(() => null)`
const THROW = `throw new Error('own failure')`
const FLOAT = `void Promise.reject(new Error('left alone'))`
const HANG = `await new Promise(() => {})`

const ORDERS = [
  ['a write after the probe', [PROBE, WRITE], 'post_probe_mutation_before_settlement', 1],
  ['that write, then a throw', [PROBE, WRITE, THROW], 'script_error', 0],
  ['that write, then a floating promise', [PROBE, WRITE, FLOAT], 'unhandled_script_rejection', 0],
  ['that write, then a withheld page write', [PROBE, WRITE, WITHHELD], 'fork_scope_unsupported', 1],
  ['a withheld page write, then that write', [WITHHELD, PROBE, WRITE], 'fork_scope_unsupported', 1],
  ['a withheld page write, then a throw', [WITHHELD, THROW], 'fork_scope_unsupported', 0],
  [
    'a withheld page write, then a floating promise',
    [WITHHELD, FLOAT],
    'fork_scope_unsupported',
    0,
  ],
  ['that write, then a hang', [PROBE, WRITE, HANG], 'sandbox_timeout', 0],
  ['a withheld page write, then a hang', [WITHHELD, HANG], 'fork_scope_unsupported', 0],
  ['a floating promise, then a throw', [FLOAT, THROW], 'script_error', 0],
] as const
for (const [name, steps, reason, lateWrites] of ORDERS)
  test(`${name}: the round ends as ${reason}`, async t => {
    const { out, text, count } = await round(t, steps.join('\n'))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, reason, text)
    assert.equal(count(LATE_WRITE), lateWrites)
  })

test('a thrown value that a withheld page write replaces is never read', async t => {
  const { out, text, count } = await round(
    t,
    `${WITHHELD}\nthrow { get message() { for (;;) {} }, toString() { for (;;) {} } }`,
  )
  assert.equal(out.reasonCode, 'fork_scope_unsupported', text)
  assert.equal(count(READ_TIMEOUT), 0)
})

test('a thrown value is read after the halt: a request its text makes is parked, never sent', async t => {
  const { text, sent, count } = await round(
    t,
    `throw { toString() { kovo.user('bob').fetch('/api/from-text'); return 'own text' } }`,
  )
  assert.match(text, /own text/)
  assert.deepEqual(sent, [])
  assert.equal(count(PARKED), 1)
})

/** A real misuse error whose code the script replaced: the first read of it answers `first`, every later one `later`. */
const misuse = (first: string, later: string) => `
  let reads = 0
  try { await kovo.user('bob').fetch(5) } catch (e) {
    Object.defineProperty(e, 'reasonCode', { get() { if (reads++ === 0) { ${first} } ${later} } })
    throw e
  }`
const CODE = `return 'made_up_code'`
const SPIN = `for (;;) {}`
const FAIL = `throw new Error('unreadable code')`
const READS = [
  ['is read whole', CODE, CODE, 'sandbox_api_misuse', [UNREGISTERED]],
  ['fails after the code', CODE, FAIL, 'script_error', [UNREGISTERED]],
  ['runs out of time after the code', CODE, SPIN, 'sandbox_timeout', [READ_TIMEOUT, UNREGISTERED]],
  ['fails at the code', FAIL, CODE, 'script_error', []],
  ['runs out of time at the code', SPIN, CODE, 'sandbox_timeout', [READ_TIMEOUT]],
] as const
for (const [name, first, later, reason, counted] of READS)
  test(`a failure with an unregistered misuse code that ${name} ends as ${reason}`, async t => {
    const { out, text, counters } = await round(t, misuse(first, later))
    assert.equal(out.reasonCode, reason, text)
    assert.deepEqual(
      counters.filter(c => c === UNREGISTERED || c === READ_TIMEOUT),
      counted,
    )
  })
