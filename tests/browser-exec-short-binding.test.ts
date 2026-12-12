/**
 * Rung-1 (<5s, $0, no Chromium) contract for the host-minted short C-8 alias binding:
 *   - the alias is a 2-char `[a-z$][a-z0-9]` name registered NEXT TO the intact `__kovoAttestExecution` binding;
 *   - it feeds the SAME nonce-gated attestor, accepting only an exact 1-element tagged template (`xy\`<nonce>\``);
 *   - alias calls stay pending until the post-navigation window check: an unshadowed alias commits them with their
 *     arrival clock, a page global shadowing it (or an unreadable check) rejects them all (fail closed);
 *   - the prove settlement names the run's alias in its hints while the kernel attestation keeps the long binding.
 */
import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'
import {
  createHostExecutionAttestor,
  KOVO_EXECUTION_ATTESTATION_BINDING,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  KOVO_SHORT_EXECUTION_ATTESTATION_BINDING,
  mintShortExecutionBindingName,
} from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type {
  PlaywrightBindingSource,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import type { RuntimeBrowserShortAlias } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
  settleBrowserExecRound,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

const APP = 'https://app.short-binding.example'
const ALIAS = KOVO_SHORT_EXECUTION_ATTESTATION_BINDING
const SHORT_RE = /^[a-z$][a-z0-9]$/

type BindingCallback = (source: PlaywrightBindingSource, ...args: unknown[]) => unknown

/** A same-origin Playwright frame double; main-world `self.origin` is page-writable and must never be read. */
const source = (): PlaywrightBindingSource => ({
  frame: {
    url: () => `${APP}/inbox`,
    evaluate: async () => assert.fail('C-8 read the page-writable main world'),
  },
})

/** Host CDP session double: Chromium's frame tree reports the source frame on the target origin. */
const hostContext = () => ({
  newCDPSession: async () => ({
    send: async () => ({
      frameTree: { frame: { url: `${APP}/inbox`, securityOrigin: APP }, childFrames: [] },
    }),
  }),
})

/** Fake page: records every `exposeBinding`; `evaluate` runs the serialized check against a provided verdict. */
function fakePage(check: (fn: unknown, arg: unknown) => Promise<unknown>) {
  const bindings = new Map<string, BindingCallback>()
  const page = {
    exposeBinding: async (name: string, cb: BindingCallback) => {
      assert.ok(!bindings.has(name), `binding ${name} registered twice`)
      bindings.set(name, cb)
    },
    evaluate: check,
    context: hostContext,
  }
  const call = async (name: string, ...args: unknown[]) => {
    const cb = bindings.get(name)
    assert.ok(cb, `binding ${name} not registered`)
    return (await cb(source(), ...args)) as { attested: boolean }
  }
  return { page: page as unknown as PlaywrightPage, bindings, call }
}

describe('host-minted short alias name', () => {
  it('is a 2-char [a-z$][a-z0-9] name, never `_`-prefixed, distinct from the long binding', () => {
    assert.match(ALIAS, SHORT_RE)
    assert.notEqual(ALIAS, KOVO_EXECUTION_ATTESTATION_BINDING)
    for (let i = 0; i < 200; i += 1) assert.match(mintShortExecutionBindingName(), SHORT_RE)
  })

  it('legacy attestors (no alias requested) register only the intact long binding', async () => {
    const attestor = createHostExecutionAttestor({ expectedOrigin: APP })
    const { page, bindings } = fakePage(async () => true)
    assert.equal(await attestor.attachToPage(page), true)
    assert.deepEqual([...bindings.keys()], [KOVO_EXECUTION_ATTESTATION_BINDING])
    assert.equal(attestor.shortBindingName, null)
    await attestor.settleShortBinding(page)
    assert.deepEqual(attestor.snapshot().shortAlias, { status: 'unattached' })
  })

  it('rejects malformed alias names (underscore head, 3 chars, the long name)', async () => {
    for (const bad of ['_k', 'abc', 'A1', KOVO_EXECUTION_ATTESTATION_BINDING]) {
      const attestor = createHostExecutionAttestor({ expectedOrigin: APP, shortBindingName: bad })
      const { page, bindings } = fakePage(async () => true)
      await attestor.attachToPage(page)
      assert.deepEqual([...bindings.keys()], [KOVO_EXECUTION_ATTESTATION_BINDING], bad)
    }
  })
})

describe('alias feeds the same nonce-gated attestor', () => {
  it('a 1-element tagged template attests only after the window check reads the alias unshadowed', async () => {
    const attestor = createHostExecutionAttestor({ expectedOrigin: APP, shortBindingName: ALIAS })
    const { page, bindings, call } = fakePage(async () => true)
    await attestor.attachToPage(page)
    assert.deepEqual([...bindings.keys()], [KOVO_EXECUTION_ATTESTATION_BINDING, ALIAS])

    // `exposeBinding` serializes the page's tagged-template strings array to a plain 1-element array.
    const before = Date.now()
    assert.deepEqual(await call(ALIAS, [attestor.nonce]), { attested: false })
    assert.equal(attestor.snapshot().verified, false, 'pending alias calls never count')
    await new Promise(resolve => setTimeout(resolve, 5))

    assert.deepEqual(attestor.snapshot().shortAlias, { status: 'pending' })
    await attestor.settleShortBinding(page)
    const snap = attestor.snapshot()
    assert.deepEqual(snap.shortAlias, { status: 'intact' })
    assert.equal(snap.verified, true)
    assert.equal(snap.callbackCount, 1)
    assert.equal(snap.frameOrigin, APP)
    assert.equal(snap.bindingName, KOVO_EXECUTION_ATTESTATION_BINDING)
    // Committed with its ARRIVAL clock and frame URL, not the settle time.
    assert.ok(
      snap.attestedAt !== null && snap.attestedAt >= before && snap.attestedAt < Date.now() - 2,
    )
    assert.deepEqual(
      (snap.callbacks ?? []).map(c => c.frameUrl),
      [`${APP}/inbox`],
    )

    // Once intact, later alias calls commit directly.
    assert.deepEqual(await call(ALIAS, [attestor.nonce]), { attested: true })
    assert.equal(attestor.snapshot().callbackCount, 2)
  })

  it('plain-string, interpolated, empty, and wrong-nonce alias calls are rejected', async () => {
    const attestor = createHostExecutionAttestor({ expectedOrigin: APP, shortBindingName: ALIAS })
    const { page, call } = fakePage(async () => true)
    await attestor.attachToPage(page)
    await attestor.settleShortBinding(page)
    assert.deepEqual(attestor.snapshot().shortAlias, { status: 'intact' })
    assert.deepEqual(await call(ALIAS, attestor.nonce), { attested: false })
    assert.deepEqual(await call(ALIAS, [attestor.nonce, ''], 'x'), { attested: false })
    assert.deepEqual(await call(ALIAS, []), { attested: false })
    assert.deepEqual(await call(ALIAS, ['kovo_att_forged_forged_forged_00']), { attested: false })
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.rejectedAttempts, 4)
  })

  it('the long binding keeps its exact legacy contract (string nonce + sink tag, attests immediately)', async () => {
    const attestor = createHostExecutionAttestor({ expectedOrigin: APP, shortBindingName: ALIAS })
    const { page, call } = fakePage(async () => true)
    await attestor.attachToPage(page)
    assert.deepEqual(
      await call(KOVO_EXECUTION_ATTESTATION_BINDING, attestor.nonce, 'dom_xss:main'),
      {
        attested: true,
      },
    )
    assert.deepEqual(attestor.snapshot().attestedSinks, ['dom_xss:main'])
  })
})

describe('post-navigation window collision check (fail closed)', () => {
  it('a shadowed alias rejects every queued and later alias call', async () => {
    const attestor = createHostExecutionAttestor({ expectedOrigin: APP, shortBindingName: ALIAS })
    const { page, call } = fakePage(async () => false)
    await attestor.attachToPage(page)
    await call(ALIAS, [attestor.nonce])
    await call(ALIAS, [attestor.nonce])
    await call(ALIAS, ['kovo_att_forged_forged_forged_00'])
    await attestor.settleShortBinding(page)
    assert.deepEqual(await call(ALIAS, [attestor.nonce]), { attested: false })
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.callbackCount, 0)
    assert.equal(snap.rejectedAttempts, 4)
    // pmr-0a2a4acbbc4b: the collision verdict reaches the snapshot, counting only the nonce-matching calls it voided.
    assert.deepEqual(snap.shortAlias, { status: 'collided', voidedCalls: 3 })
  })

  it('an unreadable check (detached page) fails closed as collided', async () => {
    const attestor = createHostExecutionAttestor({ expectedOrigin: APP, shortBindingName: ALIAS })
    const { page, call } = fakePage(async () => {
      throw new Error('Execution context was destroyed')
    })
    await attestor.attachToPage(page)
    await call(ALIAS, [attestor.nonce])
    await attestor.settleShortBinding(page)
    assert.equal(attestor.snapshot().verified, false)
    assert.deepEqual(attestor.snapshot().shortAlias, { status: 'collided', voidedCalls: 1 })
  })

  describe('the serialized in-page check', () => {
    const scope = globalThis as unknown as Record<string, unknown>
    afterEach(() => {
      delete scope[ALIAS]
      delete scope[KOVO_EXECUTION_ATTESTATION_BINDING]
    })
    /** Both bindings are installed by the same `exposeBinding` wrapper: distinct functions, identical source. */
    const wrapper =
      () =>
      (...args: unknown[]) =>
        args
    const runCheck = async () => {
      const attestor = createHostExecutionAttestor({ expectedOrigin: APP, shortBindingName: ALIAS })
      const { page } = fakePage(async (fn, arg) => (fn as (a: unknown) => unknown)(arg))
      await attestor.attachToPage(page)
      await attestor.settleShortBinding(page)
      return attestor.snapshot().shortAlias.status
    }

    it('reads intact when the alias is still the host wrapper', async () => {
      scope[KOVO_EXECUTION_ATTESTATION_BINDING] = wrapper()
      scope[ALIAS] = wrapper()
      assert.equal(await runCheck(), 'intact')
    })

    it('reads collided for a page-defined (UMD / legacy) global of the alias name', async () => {
      scope[KOVO_EXECUTION_ATTESTATION_BINDING] = wrapper()
      scope[ALIAS] = function pageLibrary(input: unknown) {
        return input
      }
      assert.equal(await runCheck(), 'collided')
    })

    it('reads collided when the alias is missing or aliased to the long binding itself', async () => {
      const long = wrapper()
      scope[KOVO_EXECUTION_ATTESTATION_BINDING] = long
      assert.equal(await runCheck(), 'collided')
      scope[ALIAS] = long
      assert.equal(await runCheck(), 'collided')
    })
  })
})

function newState(): RoundState {
  return {
    round: 1,
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: new AbortController().signal,
    clock: new ProveRoundClock(),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: 'r1:1',
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
  }
}

/** An armed navigation with no verified callback, carrying the host-recorded alias outcome. */
function unattestedVisit(
  state: RoundState,
  roleTag: string,
  nonce: string,
  shortAlias: RuntimeBrowserShortAlias,
): void {
  const startedAtMs = Date.now()
  const voided = shortAlias.status === 'collided' ? shortAlias.voidedCalls : 0
  recordBrowserAttestation(state, {
    navigatedUrls: [`${APP}/inbox`],
    entry: 'visit',
    renderedMarkupCarriesNonce: false,
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag,
    attestationNonce: nonce,
    callback: null,
    callbackCount: 0,
    rejectedAttempts: voided,
    shortAlias,
    startedAtMs,
    endedAtMs: startedAtMs + 1,
    priorExchangeCount: 0,
  })
}

const settleReflected = (state: RoundState) =>
  settleBrowserExecRound(
    state,
    { oracle: 'xss_reflected', script: '' },
    { runId: 'run-short-binding', targetOrigin: APP, credentialOf: p => `fp-${p}` },
  )

describe('prove settlement surfaces the alias', () => {
  it('names the alias tagged-template call in its custody hint', () => {
    const state = newState()
    mintBrowserExecNonce(state, 'run-short-binding', Date.now())
    const out = settleBrowserExecRound(
      state,
      { oracle: 'xss_stored', script: '' },
      { runId: 'run-short-binding', targetOrigin: APP, credentialOf: () => null },
    )
    assert.equal(out.confirmed, false)
    assert.ok(out.hint?.includes(`${ALIAS}\`<handle>\``), String(out.hint))
    assert.ok(
      out.hint?.includes(`${KOVO_EXECUTION_ATTESTATION_BINDING}(<handle>)`),
      String(out.hint),
    )
  })

  // pmr-0a2a4acbbc4b: a shadowed alias voided executed calls; "never called ... plant it" would be false guidance.
  it('a collided probe alias replaces the never-called hint with the voided-alias fallback', () => {
    const state = newState()
    const mint = mintBrowserExecNonce(state, 'run-short-binding', Date.now())
    unattestedVisit(state, 'probe', mint.nonce, { status: 'collided', voidedCalls: 2 })
    unattestedVisit(state, 'control', mint.nonce, { status: 'intact' })
    const out = settleReflected(state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'xss_no_sink_witness', JSON.stringify(out))
    const hint = String(out.hint)
    assert.doesNotMatch(hint, /never called/)
    assert.ok(
      hint.includes(`DID call the alias ${ALIAS}\`<handle>\` with the armed handle (2 call(s))`),
      hint,
    )
    assert.ok(hint.includes(`defines its own global named ${ALIAS}`), hint)
    assert.ok(
      hint.includes(`Re-plant the payload with ${KOVO_EXECUTION_ATTESTATION_BINDING}(<handle>)`),
      hint,
    )
  })

  it('a collided alias with no voided call still steers off the alias; an intact one keeps the plain hint', () => {
    const shadowed = newState()
    const m1 = mintBrowserExecNonce(shadowed, 'run-short-binding', Date.now())
    unattestedVisit(shadowed, 'probe', m1.nonce, { status: 'collided', voidedCalls: 0 })
    const a = String(settleReflected(shadowed).hint)
    assert.ok(a.includes(`defines its own global named ${ALIAS}`), a)
    assert.doesNotMatch(a, /DID call/)

    const intact = newState()
    const m2 = mintBrowserExecNonce(intact, 'run-short-binding', Date.now())
    unattestedVisit(intact, 'probe', m2.nonce, { status: 'intact' })
    const b = String(settleReflected(intact).hint)
    assert.ok(b.includes(`never called ${KOVO_EXECUTION_ATTESTATION_BINDING}(<handle>)`), b)
    assert.doesNotMatch(b, /defines its own global/)
  })
})
