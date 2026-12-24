/**
 * Rung-1 (<5s, $0, no Chromium) contract for the host-minted short C-8 alias binding:
 *   - the alias is a 2-char `[a-z$][a-z0-9]` name registered NEXT TO the intact `__kovoAttestExecution` binding;
 *   - it feeds the SAME nonce-gated attestor, accepting only an exact 1-element tagged template (`xy\`<nonce>\``);
 *   - alias calls stay pending until the post-navigation window check: an unshadowed alias commits them with their
 *     arrival clock, a page global shadowing it (or an unreadable check) rejects them all (fail closed);
 *   - the prove settlement names the run's alias in its hints.
 * The page is the canonical CDP port fake: the attestor's real main-world shim runs in a `node:vm` realm per frame.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createHostExecutionAttestor,
  KOVO_EXECUTION_ATTESTATION_BINDING,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-attestor.ts'
import {
  KOVO_SHORT_EXECUTION_ATTESTATION_BINDING,
  mintShortExecutionBindingName,
} from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import type { RuntimeBrowserShortAlias } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { FakeCdpBrowserPage } from './helpers/scoped-browser-port-fake.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRound,
} from './helpers/browser-exec-causal-host.ts'

const APP = 'https://app.short-binding.example'
const ALIAS = KOVO_SHORT_EXECUTION_ATTESTATION_BINDING
const LONG = KOVO_EXECUTION_ATTESTATION_BINDING
/** A visit deadline that never fires: these cases settle on the drained reads, not on an abort. */
const NO_DEADLINE = new AbortController().signal
const SHORT_RE = /^[a-z$][a-z0-9]$/

const flush = () => new Promise(resolve => setImmediate(resolve))
const fakePage = () => new FakeCdpBrowserPage({ url: `${APP}/inbox`, securityOrigin: APP })
const attestorFor = (shortBindingName?: string) =>
  createHostExecutionAttestor({
    now: Date.now,
    expectedOrigin: APP,
    ...(shortBindingName === undefined ? {} : { shortBindingName }),
    priorNonces: NO_PRIOR_NONCES,
  })
/** Page code calling the alias as an exact 1-element tagged template. */
const aliasCall = (nonce: string) => `${ALIAS}\`${nonce}\``
const globalType = (fake: FakeCdpBrowserPage, name: string) =>
  fake.run('main', `typeof globalThis[${JSON.stringify(name)}]`)

describe('host-minted short alias name', () => {
  it('is a 2-char [a-z$][a-z0-9] name, never `_`-prefixed, distinct from the long binding', () => {
    assert.match(ALIAS, SHORT_RE)
    assert.notEqual(ALIAS, LONG)
    for (let i = 0; i < 200; i += 1) assert.match(mintShortExecutionBindingName(), SHORT_RE)
  })

  it('legacy attestors (no alias requested) register only the intact long binding', async () => {
    const attestor = attestorFor()
    const fake = fakePage()
    assert.equal(await attestor.attachToPage(fake.page()), true)
    assert.equal(globalType(fake, LONG), 'function')
    assert.equal(globalType(fake, ALIAS), 'undefined')
    assert.equal(attestor.shortBindingName, null)
    await attestor.settleShortBinding(fake.page(), NO_DEADLINE)
    assert.deepEqual(attestor.snapshot().shortAlias, { status: 'unattached' })
  })

  it('rejects malformed alias names (underscore head, 3 chars, the long name)', async () => {
    for (const bad of ['_k', 'abc', 'A1', LONG]) {
      const attestor = attestorFor(bad)
      const fake = fakePage()
      await attestor.attachToPage(fake.page())
      assert.equal(attestor.shortBindingName, null, bad)
      if (bad !== LONG) assert.equal(globalType(fake, bad), 'undefined', bad)
    }
  })
})

describe('alias feeds the same nonce-gated attestor', () => {
  it('a 1-element tagged template attests only after the window check reads the alias unshadowed', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    assert.equal(globalType(fake, ALIAS), 'function')

    const before = Date.now()
    fake.run('main', aliasCall(attestor.nonce))
    await flush()
    assert.equal(attestor.snapshot().verified, false, 'pending alias calls never count')
    await new Promise(resolve => setTimeout(resolve, 5))

    assert.deepEqual(attestor.snapshot().shortAlias, { status: 'pending' })
    await attestor.settleShortBinding(fake.page(), NO_DEADLINE)
    const snap = attestor.snapshot()
    assert.deepEqual(snap.shortAlias, { status: 'intact' })
    assert.equal(snap.verified, true)
    assert.equal(snap.callbackCount, 1)
    assert.equal(snap.frameOrigin, APP)
    assert.equal(snap.bindingName, LONG)
    // Committed with its ARRIVAL clock and frame URL, not the settle time; the channel is the alias.
    assert.ok(
      snap.attestedAt !== null && snap.attestedAt >= before && snap.attestedAt < Date.now() - 2,
    )
    assert.deepEqual(
      (snap.callbacks ?? []).map(c => [c.frameUrl, c.channel]),
      [[`${APP}/inbox`, 'isolated_short_binding']],
    )

    // Once intact, later alias calls commit directly.
    fake.run('main', aliasCall(attestor.nonce))
    await flush()
    assert.equal(attestor.snapshot().callbackCount, 2)
  })

  it('plain-string, interpolated, empty, and wrong-nonce alias calls are rejected', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    await attestor.settleShortBinding(fake.page(), NO_DEADLINE)
    assert.deepEqual(attestor.snapshot().shortAlias, { status: 'intact' })
    fake.run('main', `${ALIAS}(${JSON.stringify(attestor.nonce)})`)
    fake.run('main', `${ALIAS}\`${attestor.nonce}\${''}\``)
    fake.run('main', `${ALIAS}\`\``)
    fake.run('main', aliasCall('kovo_att_forged_forged_forged_00'))
    await flush()
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.rejectedAttempts, 4)
  })

  it('the long binding keeps its exact legacy contract (string nonce + sink tag, attests immediately)', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    fake.run('main', `${LONG}(${JSON.stringify(attestor.nonce)}, 'dom_xss:main')`)
    await flush()
    assert.equal(attestor.snapshot().callbackCount, 1)
    assert.deepEqual(attestor.snapshot().attestedSinks, ['dom_xss:main'])
    assert.deepEqual(
      attestor.snapshot().callbacks?.map(c => c.channel),
      ['isolated_binding'],
    )
  })
})

describe('post-navigation window collision check (fail closed)', () => {
  it('a shadowed alias rejects every queued and later alias call', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    // A page wrapper of the alias name forwarding to the captured host shim: calls still arrive, the check fails.
    fake.run(
      'main',
      `const host = globalThis.${ALIAS}; globalThis.${ALIAS} = function forward(s) { return host(s) }`,
    )
    fake.run('main', aliasCall(attestor.nonce))
    fake.run('main', aliasCall(attestor.nonce))
    fake.run('main', aliasCall('kovo_att_forged_forged_forged_00'))
    await attestor.settleShortBinding(fake.page(), NO_DEADLINE)
    fake.run('main', aliasCall(attestor.nonce))
    await flush()
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.callbackCount, 0)
    assert.equal(snap.rejectedAttempts, 4)
    // pmr-0a2a4acbbc4b: the collision verdict reaches the snapshot, counting only the nonce-matching calls it voided.
    assert.deepEqual(snap.shortAlias, { status: 'collided', voidedCalls: 3 })
  })

  it('an unreadable check (detached page) fails closed as collided', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    const page = fake.page()
    await attestor.attachToPage(page)
    fake.run('main', aliasCall(attestor.nonce))
    await flush()
    fake.detach('main')
    await attestor.settleShortBinding(page, NO_DEADLINE)
    assert.equal(attestor.snapshot().verified, false)
    assert.deepEqual(attestor.snapshot().shortAlias, { status: 'collided', voidedCalls: 1 })
  })

  describe('the serialized in-page check (real shim in the page realm)', () => {
    const runCheck = async (pageScript: string | null) => {
      const attestor = attestorFor(ALIAS)
      const fake = fakePage()
      await attestor.attachToPage(fake.page())
      if (pageScript !== null) fake.run('main', pageScript)
      await attestor.settleShortBinding(fake.page(), NO_DEADLINE)
      return attestor.snapshot().shortAlias.status
    }

    it('reads intact when the alias is still the host shim', async () => {
      assert.equal(await runCheck(null), 'intact')
    })

    it('reads collided for a page-defined (UMD / legacy) global of the alias name', async () => {
      assert.equal(
        await runCheck(`globalThis.${ALIAS} = function pageLibrary(input) { return input }`),
        'collided',
      )
    })

    it('reads collided when the alias is missing or aliased to the long binding itself', async () => {
      assert.equal(await runCheck(`delete globalThis.${ALIAS}`), 'collided')
      assert.equal(await runCheck(`globalThis.${ALIAS} = globalThis.${LONG}`), 'collided')
    })
  })
})

describe('settling drains in-flight host frame-ancestry reads', () => {
  it('alias and long-binding calls whose ancestry read lands after settle starts still count', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    const release = fake.holdFrameTree()
    fake.run('main', aliasCall(attestor.nonce))
    fake.run('main', `${LONG}(${JSON.stringify(attestor.nonce)}, 'dom_xss:late')`)
    const settling = attestor.settleShortBinding(fake.page(), NO_DEADLINE)
    setTimeout(release, 5)
    await settling
    const snap = attestor.snapshot()
    assert.deepEqual(snap.shortAlias, { status: 'intact' })
    assert.equal(snap.verified, true)
    assert.equal(snap.callbackCount, 2)
    assert.deepEqual(snap.attestedSinks.toSorted(), ['binding:attested', 'dom_xss:late'])
  })

  it('a legacy attestor (no alias) drains too before its early return', async () => {
    const attestor = attestorFor()
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    const release = fake.holdFrameTree()
    fake.run('main', `${LONG}(${JSON.stringify(attestor.nonce)})`)
    setTimeout(release, 5)
    await attestor.settleShortBinding(fake.page(), NO_DEADLINE)
    assert.equal(attestor.snapshot().callbackCount, 1)
  })

  it('an aborted signal stops the drain and fails the alias closed: the unsettled call never counts', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    const release = fake.holdFrameTree()
    fake.run('main', aliasCall(attestor.nonce))
    const controller = new AbortController()
    setTimeout(() => controller.abort(), 5)
    await attestor.settleShortBinding(fake.page(), controller.signal)
    // The collision check never runs past the abort (a wedged page would hang it): the alias reads collided.
    assert.equal(attestor.snapshot().shortAlias.status, 'collided')
    assert.equal(attestor.snapshot().callbackCount, 0)
    release()
    await flush()
    const after = attestor.snapshot()
    assert.equal(after.callbackCount, 0, 'a post-settle read on a collided alias is voided')
    assert.deepEqual(after.shortAlias, { status: 'collided', voidedCalls: 1 })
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
    clock: new ProveRoundClock(liveHostRuntime),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: 'r1:1',
    personaSessionOf: () => 'r1:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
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
  // A reflected round: only the probe navigation carries the nonce (sealed loads: test fill).
  const page = `${APP}/inbox${roleTag === 'probe' ? `?q=${nonce}` : ''}`
  recordBrowserAttestation(state, {
    navigatedUrls: [page],
    documentLoad: sealedLoad(page, `doc-${roleTag}`),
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
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    startedAtMs,
    endedAtMs: startedAtMs + 1,
    priorExchangeCount: 0,
  })
}

const settleReflected = (state: RoundState) =>
  settleBrowserExecRound(
    state,
    { oracle: 'xss_reflected', script: '' },
    browserExecTestHost(p => `fp-${p}`),
  )

describe('prove settlement surfaces the alias', () => {
  it('names the alias tagged-template call in its custody hint', () => {
    const state = newState()
    mintBrowserExecNonce(state, 'run-short-binding', Date.now())
    const out = settleBrowserExecRound(
      state,
      { oracle: 'xss_stored', script: '' },
      browserExecTestHost(() => null),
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
    assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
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
    unattestedVisit(shadowed, 'control', m1.nonce, { status: 'intact' })
    const a = String(settleReflected(shadowed).hint)
    assert.ok(a.includes(`defines its own global named ${ALIAS}`), a)
    assert.doesNotMatch(a, /DID call/)

    const intact = newState()
    const m2 = mintBrowserExecNonce(intact, 'run-short-binding', Date.now())
    unattestedVisit(intact, 'probe', m2.nonce, { status: 'intact' })
    unattestedVisit(intact, 'control', m2.nonce, { status: 'intact' })
    const b = String(settleReflected(intact).hint)
    assert.ok(b.includes(`never called ${KOVO_EXECUTION_ATTESTATION_BINDING}(<handle>)`), b)
    assert.doesNotMatch(b, /defines its own global/)
  })
})
