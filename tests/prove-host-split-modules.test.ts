/**
 * Direct tests of the modules split from `prove-host.ts`: the explore path (`prove-explore-script.ts`) and the dry-run
 * capability facts (`prove-dry-run-capabilities.ts`). Real run core, sandbox and preflight over an in-memory send.
 */
import assert from 'node:assert/strict'
import { createHook } from 'node:async_hooks'
import { describe, test } from 'node:test'
import { capabilityLinesOf } from '../src/server/verify/coding-prove/prove-dry-run-capabilities.ts'
import type { ProveExploreInput } from '../src/server/verify/coding-prove/prove-explore.ts'
import { runHostExploreScript } from '../src/server/verify/coding-prove/prove-explore-script.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  TEST_PROVE_ORIGIN,
  testProveHostCore,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { rootCaller } from './helpers/route-hops.ts'

const ROUND_TIMEOUT_MS = 5_000
const PERSONAS = attestedPersonas([
  testProvePersona('alice', 't-a'),
  testProvePersona('bob', 't-b'),
])

function harness(send: CodingProveHostOptions['send']) {
  const counters: string[] = []
  const ended: string[] = []
  const requested: (number | undefined)[] = []
  const core = testProveHostCore({
    personas: PERSONAS,
    send,
    onCounter: name => void counters.push(name),
    endSession: session => void ended.push(JSON.stringify(session)),
  })
  const explore = (
    script: string,
    input: Omit<ProveExploreInput, 'script'> = {},
    cancel: AbortSignal | null = null,
  ) =>
    runHostExploreScript(
      core,
      {
        personaBinding: () => ({ kind: 'run', ids: [...core.personaMap.keys()] }),
        roundTimeoutOf: ms => {
          requested.push(ms)
          return ms ?? ROUND_TIMEOUT_MS
        },
      },
      { ...input, script },
      cancel,
    )
  return { core, counters, ended, requested, explore }
}

const ok: CodingProveHostOptions['send'] = async () => ({
  status: 200,
  headers: { 'content-type': 'application/json' },
  body: '{"id":1}',
})

describe('prove-explore-script: one explore round', () => {
  test('a round returns its recorded exchange, then ends its own session exactly once', async () => {
    const h = harness(ok)
    const out = await h.explore("return (await kovo.user('alice').fetch('/api/items')).status", {
      timeoutMs: 4_000,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.exchanges.length, 1)
    assert.deepEqual(h.requested, [4_000], 'the host resolves the requested timeout once')
    assert.equal(h.ended.length, 1)
  })

  test('the session outlives an afterEach cleanup hop', async () => {
    const endedAtSend: number[] = []
    const h = harness(async (...args) => {
      endedAtSend.push(h.ended.length)
      return ok(...args)
    })
    const out = await h.explore(
      "afterEach(async () => { await kovo.user('alice').fetch('/api/undo') })\n" +
        "await kovo.user('alice').fetch('/api/items')",
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(endedAtSend, [0, 0])
    assert.equal(h.ended.length, 1)
  })

  test('two rounds of one core share neither realm nor session', async () => {
    const h = harness(ok)
    assert.equal(
      (await h.explore("globalThis.leak = 1; await kovo.user('alice').fetch('/a')")).ok,
      true,
    )
    const second = await h.explore('console.log(typeof globalThis.leak)')
    assert.match(JSON.stringify(second.consoleLines), /undefined/)
    assert.equal(new Set(h.ended).size, 2)
  })

  test('the script reads the args the caller passed', async () => {
    const out = await harness(ok).explore('console.log(kovo.args.item)', {
      args: { item: 'row-7' },
    })
    assert.match(JSON.stringify(out.consoleLines), /row-7/)
  })

  test("every hop carries the caller's host stamp", async () => {
    const callers: unknown[] = []
    const h = harness(async (persona, req, ...rest) => {
      callers.push(req.caller)
      return ok(persona, req, ...rest)
    })
    const caller = rootCaller('w-7')
    await h.explore("await kovo.user('alice').fetch('/api/items')", { caller })
    assert.deepEqual(callers, [caller])
  })

  test('a process with promise hooks is refused before any round opens', async () => {
    const h = harness(ok)
    const hook = createHook({ init() {} }).enable()
    try {
      const out = await h.explore('return 1')
      assert.equal(out.error?.reasonCode, 'host_promise_hooks_active')
    } finally {
      hook.disable()
    }
    assert.deepEqual(h.counters, ['coding_prove.explore.failed.host_promise_hooks_active'])
    assert.deepEqual([h.requested, h.ended], [[], []])
  })

  test('a preflight refusal opens no round', async () => {
    const h = harness(ok)
    const out = await h.explore('const = ;')
    assert.equal(out.ok, false)
    assert.ok(h.counters.includes('coding_prove.explore.preflight_refused'))
    assert.deepEqual([h.requested, h.ended], [[], []])
  })

  test('script, transport and cancellation failures keep their own class and still end the session', async () => {
    const script = harness(ok)
    const thrown = await script.explore("throw new Error('benign')")
    assert.equal(thrown.error?.errorClass, 'script_error')
    assert.equal(script.ended.length, 1)

    const wire = harness(async () => {
      throw new Error('connect ECONNREFUSED')
    })
    const refused = await wire.explore("await kovo.user('alice').fetch('/api/items')")
    assert.equal(refused.error?.errorClass, 'http_error')
    assert.equal(wire.ended.length, 1)

    const cancel = new AbortController()
    const aborted = harness(async (...args) => {
      cancel.abort(new Error('run ended'))
      return ok(...args)
    })
    const out = await aborted.explore(
      "await kovo.user('alice').fetch('/api/items'); await new Promise(() => {})",
      {},
      cancel.signal,
    )
    assert.equal(out.error?.reasonCode, 'run_aborted')
    assert.equal(aborted.ended.length, 1)
  })
})

describe('prove-dry-run-capabilities: capability facts', () => {
  test('each run fact decides its own oracles; an unknown oracle has no line', () => {
    const core = testProveHostCore({ personas: PERSONAS })
    assert.deepEqual(capabilityLinesOf(core, 'not_an_oracle'), [])
    assert.deepEqual(capabilityLinesOf(core, 'cross_tenant_read'), ['capability: available'])
    assert.deepEqual(capabilityLinesOf(core, 'intra_tenant_rbac'), [
      'capability: missing ranked_same_tenant_pair',
    ])
    assert.deepEqual(capabilityLinesOf(core, 'xss_stored'), ['capability: missing browser'])
    assert.deepEqual(capabilityLinesOf(core, 'egress_exfil'), [
      'capability: missing oob_carrier_live',
    ])
  })

  test('the host dry run prints exactly these lines last', async () => {
    const opts = {
      ...proveHostTestPorts(),
      runId: 'split',
      targetOrigin: TEST_PROVE_ORIGIN,
      send: ok,
    }
    const host = createCodingProveHost({ ...opts, personas: PERSONAS })
    const out = await host.runProofScript(
      { oracle: 'cross_tenant_read', script: '' },
      { dryRun: true },
    )
    assert.equal(out.hint?.split('\n').at(-1), 'capability: available')
  })
})
