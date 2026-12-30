/**
 * Rung-1 guard (<5s, $0, no network) for four proof-script papercuts:
 *   1. `kovo.control(fn, { after })` names the block that takes `after` and the `{ observe }` replacement;
 *   2. the realm has the standard `setTimeout` / `clearTimeout`, and no timer outlives the phase that armed it;
 *   3. a response member read off the `kovo.probe` result is told which arm to read;
 *   4. a misplaced sink nonce, a missing clean twin and a missing stored baseline each carry a runnable one-line recipe.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { type HostRuntime, liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { unarmedBrowserExecHint } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import { primitiveOptions } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import { createRoundTimers } from '../src/server/verify/coding-prove/prove-realm-timers.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { CONTROL_KEYS } from '../src/server/verify/coding-prove/prove-sdk-misuse-hints.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

function hostOf() {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'na-2-sdk-dx',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      const { pathname } = new URL(req.url)
      sent.push(`${req.method ?? 'GET'} ${pathname}`)
      const headers = { 'content-type': 'application/json' }
      return { status: 200, headers, body: JSON.stringify({ done: sent.length > 2 }) }
    },
  })
  const prove = (script: string, more: { oracle?: string; mode?: string } = {}) =>
    host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', ...more, script })
  const explore = (script: string, timeoutMs = 4_000) =>
    host.runExploreScript({ script, timeoutMs })
  return { sent, prove, explore }
}

const hardMessagesOf = (script: string): string[] =>
  checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface()).hardErrors.map(
    e => e.message,
  )

describe('1. kovo.control options', () => {
  const REPLACEMENT = 'await kovo.control(fn, { observe: () => owner.fetch(url) })'
  const PROBE_OWNS_AFTER = /kovo\.probe\(fn, opts\) is the one that takes [^.]*\{ after \}/
  const runtimeMessage = (raw: object): string => {
    try {
      primitiveOptions(raw, 'control', CONTROL_KEYS, 'usage')
    } catch (err) {
      assert.ok(err instanceof ProveSandboxApiMisuseError)
      return err.message
    }
    return assert.fail('admitted')
  }

  it('{ after } is named a kovo.probe option, with the replacement, by the preflight and the round', () => {
    const [preflight] = hardMessagesOf(
      `const read = () => kovo.user('alice').fetch('/a')\nawait kovo.control(read, { after: read })`,
    )
    for (const message of [preflight ?? '', runtimeMessage({ after: () => 1 })]) {
      assert.match(message, PROBE_OWNS_AFTER)
      assert.ok(message.includes(REPLACEMENT), message)
    }
  })

  it('the preflight refuses it in a named control too, and admits { observe }', () => {
    const read = `const read = () => kovo.user('alice').fetch('/a')\n`
    const named = hardMessagesOf(`${read}await kovo.control('recheck', read, { after: read })`)
    assert.match(named.join(), PROBE_OWNS_AFTER)
    for (const args of ['read, { observe: read }', `'recheck', read, { observe: read }`])
      assert.deepEqual(hardMessagesOf(`${read}await kovo.control(${args})`), [], args)
  })

  it('an option no block takes gets the replacement too', () => {
    const message = runtimeMessage({ settle: 1 })
    assert.match(message, /unknown option "settle" \(allowed: observe\)/)
    assert.ok(message.includes(REPLACEMENT), message)
  })

  it('a computed options object is refused by the round itself', async () => {
    const { explore, sent } = hostOf()
    const out = await explore(
      `const opts = { after: () => 1 } as any\nawait kovo.control(() => kovo.user('alice').fetch('/a'), opts)`,
    )
    assert.match(out.error?.message ?? '', PROBE_OWNS_AFTER)
    assert.deepEqual(sent, [])
  })
})

/** The live runtime, counting the timers it still holds. */
function countingRuntime() {
  const live = new Set<object>()
  const runtime: Pick<HostRuntime, 'schedule'> = {
    schedule: (ms, fire, liveness) => {
      const key = {}
      live.add(key)
      const timer = liveHostRuntime.schedule(
        ms,
        () => {
          live.delete(key)
          fire()
        },
        liveness,
      )
      return {
        dispose: () => {
          live.delete(key)
          timer.dispose()
        },
      }
    },
  }
  return { live, runtime }
}

describe('2. standard timers', () => {
  const settled = () => delay(0)
  const timersOf = () => {
    const [phase, { live, runtime }] = [new AbortController(), countingRuntime()]
    const fired: string[] = []
    const timers = createRoundTimers({
      runtime,
      signalNow: () => phase.signal,
      enter: async fire => fire(),
    })
    return { phase, live, fired, timers }
  }

  it('phase abort releases every pending timer at once, and a halted phase arms none', async () => {
    const { phase, live, fired, timers } = timersOf()
    for (const name of ['a', 'b']) timers.arm(() => fired.push(name), 60_000)
    await settled()
    assert.equal(live.size, 2)
    phase.abort()
    assert.equal(live.size, 0)
    timers.arm(() => fired.push('late'), 0)
    await delay(5)
    assert.deepEqual([live.size, fired], [0, []])
  })

  it('an abort before the host queue armed the timer leaves none', async () => {
    const { phase, live, fired, timers } = timersOf()
    timers.arm(() => fired.push('a'), 0)
    phase.abort()
    await delay(5)
    assert.deepEqual([live.size, fired], [0, []])
  })

  it('clear and clearAll release only what is pending', async () => {
    const { live, fired, timers } = timersOf()
    const first = timers.arm(() => fired.push('cleared'), 0)
    timers.clear(first)
    timers.clear(first)
    timers.arm(() => fired.push('ran'), 0)
    await delay(5)
    assert.deepEqual(fired, ['ran'])
    timers.arm(() => fired.push('other pass'), 60_000)
    await settled()
    timers.clearAll()
    assert.equal(live.size, 0)
  })

  it('a script polls a queued job, passes arguments by identity and clears a timer', async () => {
    const { explore, sent } = hostOf()
    const out = await explore(`
      const alice = kovo.user('alice')
      const seen: string[] = []
      const dropped = setTimeout(() => seen.push('dropped'), 1)
      clearTimeout(dropped)
      clearTimeout(undefined)
      const token = {}
      await new Promise<void>(r => setTimeout((x: object) => { seen.push(String(x === token)); r() }, 5, token))
      for (;;) {
        const job = await (await alice.fetch('/job')).json()
        if (job.done) break
        await new Promise(r => setTimeout(r, 5))
      }
      return seen.join()`)
    assert.equal(out.returnValue, 'true', JSON.stringify(out.error))
    assert.equal(sent.length, 3)
  })

  for (const [end, tail] of [
    ['returns', ''],
    ['throws', `\nthrow new Error('stop')`],
    ['times out', `\nawait new Promise(() => {})`],
  ] as const)
    it(`a round that ${end} never runs a timer still pending`, async () => {
      const { explore, sent } = hostOf()
      const out = await explore(
        `setTimeout(() => void kovo.user('alice').fetch('/late'), 400)${tail}`,
        250,
      )
      assert.equal(out.ok, tail === '', JSON.stringify(out))
      await delay(450)
      assert.deepEqual(sent, [])
    })

  it('a throwing handler fails the round, never the host process', async () => {
    const { explore } = hostOf()
    const out = await explore(
      `setTimeout(() => { throw new Error('boom') }, 1)\nawait new Promise(r => setTimeout(r, 20))`,
    )
    assert.equal(out.ok, false)
    assert.match(out.error?.message ?? '', /boom/)
  })

  it('a spinning handler is cut at the round deadline', async () => {
    const { explore } = hostOf()
    const out = await explore(
      `setTimeout(() => { for (;;) {} }, 1)\nawait new Promise(() => {})`,
      200,
    )
    assert.equal(out.error?.reasonCode, 'sandbox_timeout', JSON.stringify(out))
  })

  it('an afterEach cleanup waits on its own timers', async () => {
    const { explore, sent } = hostOf()
    await explore(`afterEach(async () => {
      await new Promise(r => setTimeout(r, 5))
      await kovo.user('alice').fetch('/restore', { method: 'POST' })
    })`)
    assert.deepEqual(sent, ['POST /restore'])
  })
})

describe('3. the kovo.probe result is no response', () => {
  const PROBE = `const r = await kovo.probe(() => kovo.user('bob').fetch('/a'))`

  it('the preflight names the arm to read', () => {
    for (const member of ['json()', 'text()', 'status']) {
      const [message = ''] = hardMessagesOf(`${PROBE}\nr.${member}`)
      assert.match(message, /does not exist on type 'KovoProveResult'/)
      assert.match(message, /const \{ probe \} = await kovo\.probe\(fn\); probe\.status/)
    }
    assert.deepEqual(hardMessagesOf(`${PROBE}\nawait r.probe.json()`), [])
  })

  it('an untyped read gets the same line from the round; another missing method does not', async () => {
    for (const [call, hinted] of [
      ['json', true],
      ['text', true],
      ['blobs', false],
    ] as const) {
      const out = await hostOf().prove(`${PROBE} as any\nawait r.${call}()`)
      assert.equal(out.reasonCode, 'script_error', JSON.stringify(out))
      assert.match(out.hint ?? '', new RegExp(`${call} is not a function`))
      assert.equal((out.hint ?? '').includes('const { probe } = await kovo.probe(fn)'), hinted)
    }
  })
})

describe('4. browser and stored recipes', () => {
  it('a sink nonce sent in setup or control is told what to send there and where the nonce goes', async () => {
    for (const block of ['setup', 'control']) {
      const { prove } = hostOf()
      const out = await prove(
        `const nonce = kovo.mint('browserExecNonce')
        await kovo.${block}(() => kovo.user('alice').fetch('/a', { method: 'POST', json: { nonce } }))`,
        { oracle: 'xss_stored', mode: undefined },
      )
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      const hint = out.hint ?? ''
      assert.ok(hint.includes(`kovo.${block}(() => writer.fetch(url, <init without the nonce>))`))
      assert.match(hint, /kovo\.probe\(\(\) => writer\.fetch\(url, init\), \{ observe: async/)
    }
  })

  it('a stored round is given the benign write + visit control, and the probe placement', () => {
    const probe = {
      ...{
        persona: 'bob',
        committedUrls: ['http://app.test/feed'],
        attestationNonce: 'armed-nonce',
      },
    } as unknown as BrowserAttestationRecord
    const round = { probe, blocker: { kind: 'none' } } as const
    const twin = unarmedBrowserExecHint('clean_twin_missing', 'xss_stored', round)
    assert.ok(twin.includes("const viewer = kovo.user('bob'); const id = "), twin)
    assert.match(twin, /const id = await kovo\.setup\(\(\) => save\(<plain text>\)\)/)
    assert.match(
      twin,
      /await kovo\.control\(async \(\) => \{ const page = await viewer\.newPage\(\)/,
    )
    const write = unarmedBrowserExecHint('stored_write_missing', 'xss_stored', round)
    assert.match(write, /inside kovo\.probe \(never kovo\.setup \/ kovo\.control\)/)
  })

  /** The stored `compute_expr` blocks, as the recipe words them, with or without the baseline read. */
  const stored = (baseline: string): string => `
    const user = kovo.user('alice')
    const m = kovo.mint('mathChallenge')
    const store = (note: string) => user.fetch('/note', { method: 'POST', json: { note } })
    const render = () => user.fetch('/render')
    ${baseline}
    await kovo.control(() => store(m.benign))
    await kovo.control('afterRead', render)
    await kovo.probe(() => store(m.expr), { after: render })`

  it('missing_stored_baseline prints a script order that clears it', async () => {
    const route = { oracle: 'compute_expr', mode: 'stored' }
    const gap = await hostOf().prove(stored(''), route)
    assert.equal(gap.reasonCode, 'missing_stored_baseline', JSON.stringify(gap))
    assert.match(gap.hint ?? '', /await kovo\.setup\(render\); await kovo\.control/)
    const fixed = await hostOf().prove(stored('await kovo.setup(render)'), route)
    assert.equal(fixed.confirmed, false)
    assert.notEqual(fixed.reasonCode, 'missing_stored_baseline')
    assert.doesNotMatch(fixed.hint ?? '', /await kovo\.setup\(render\)/)
  })
})
