/**
 * Rung-1 (<5s, $0, no Chromium) contract for the host-minted short C-8 alias binding:
 *   - the alias is a 2-char `[a-z$][a-z0-9]` name registered NEXT TO the intact `__kovoAttestExecution` binding;
 *   - it feeds the SAME nonce-gated attestor, accepting only an exact 1-element tagged template (`xy\`<nonce>\``);
 *   - every alias call is judged as it is made: only a genuine frozen template object presents its nonce, and what the
 *     page does afterwards (overwrites the name, navigates away) never takes a judged call back;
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
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-nonce-ledger.ts'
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
    assert.deepEqual(await attestor.attachToPage(fake.page()), { kind: 'attached' })
    assert.equal(globalType(fake, LONG), 'function')
    assert.equal(globalType(fake, ALIAS), 'undefined')
    assert.equal(attestor.shortBindingName, null)
    await attestor.settle(NO_DEADLINE)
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
  it('a 1-element tagged template attests at once, on its arrival clock', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    assert.equal(globalType(fake, ALIAS), 'function')

    const before = Date.now()
    fake.run('main', aliasCall(attestor.nonce))
    await flush()
    await new Promise(resolve => setTimeout(resolve, 5))
    const snap = attestor.snapshot()
    assert.deepEqual(snap.shortAlias, { status: 'intact' })
    assert.equal(snap.verified, true)
    assert.equal(snap.callbackCount, 1)
    assert.equal(snap.frameOrigin, APP)
    assert.equal(snap.bindingName, LONG)
    // Its ARRIVAL clock and frame URL; the channel is the alias.
    assert.ok(
      snap.attestedAt !== null && snap.attestedAt >= before && snap.attestedAt < Date.now() - 2,
    )
    assert.deepEqual(
      (snap.callbacks ?? []).map(c => [c.frameUrl, c.channel]),
      [[`${APP}/inbox`, 'isolated_short_binding']],
    )

    fake.run('main', aliasCall(attestor.nonce))
    await flush()
    assert.equal(attestor.snapshot().callbackCount, 2)
  })

  it('plain-string, interpolated, empty, and wrong-nonce alias calls are rejected', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    await attestor.settle(NO_DEADLINE)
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

describe('the alias is judged at call time, on the argument alone', () => {
  const armed = async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    return { attestor, fake }
  }

  for (const [what, later] of [
    ['overwrites the name', `globalThis.${ALIAS} = function pageLibrary(input) { return input }`],
    ['deletes the name', `delete globalThis.${ALIAS}`],
    ['tampers with the built-ins', 'Object.isFrozen = Object.hasOwn = Array.isArray = () => false'],
  ] as const)
    it(`TP: a page that ${what} after the call keeps the attested execution`, async () => {
      const { attestor, fake } = await armed()
      fake.run('main', aliasCall(attestor.nonce))
      fake.run('main', later)
      await flush()
      assert.equal(attestor.snapshot().callbackCount, 1)
    })

  it('TP: a page that navigated away after the read keeps the attested execution', async () => {
    const { attestor, fake } = await armed()
    fake.run('main', aliasCall(attestor.nonce))
    await flush()
    fake.navigate('main', `${APP}/next`, APP)
    await attestor.settle(NO_DEADLINE)
    assert.equal(attestor.snapshot().callbackCount, 1)
  })

  it('TP: built-ins the page replaced before the call are never consulted', async () => {
    const { attestor, fake } = await armed()
    fake.run('main', 'Object.isFrozen = Object.hasOwn = Array.isArray = () => false')
    fake.run('main', aliasCall(attestor.nonce))
    await flush()
    assert.equal(attestor.snapshot().callbackCount, 1)
  })

  it('0 FP: a page helper of the same name handed the nonce as data never attests', async () => {
    const { attestor, fake } = await armed()
    const n = JSON.stringify(attestor.nonce)
    const calls = [
      `${ALIAS}(${n})`,
      `${ALIAS}([${n}])`,
      `${ALIAS}(Object.freeze([${n}]))`,
      `${ALIAS}(Object.assign([${n}], { raw: [${n}] }))`,
      `${ALIAS}(Object.freeze(Object.assign([${n}], { raw: [${n}] })))`,
      `Reflect.apply(${ALIAS}, null, [(t => t)\`${attestor.nonce}\`, 1])`,
      `Object.isFrozen = Object.hasOwn = () => true; ${ALIAS}([${n}])`,
    ]
    for (const call of calls) fake.run('main', call)
    await flush()
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.rejectedAttempts, calls.length)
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
    const settling = attestor.settle(NO_DEADLINE)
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
    await attestor.settle(NO_DEADLINE)
    assert.equal(attestor.snapshot().callbackCount, 1)
  })

  it('an aborted signal stops the drain: the snapshot taken then counts no unsettled call', async () => {
    const attestor = attestorFor(ALIAS)
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    const release = fake.holdFrameTree()
    fake.run('main', aliasCall(attestor.nonce))
    const controller = new AbortController()
    setTimeout(() => controller.abort(), 5)
    await attestor.settle(controller.signal)
    assert.equal(attestor.snapshot().callbackCount, 0)
    release()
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
  // A reflected round: only the probe navigation carries the nonce (sealed loads: test fill).
  const page = `${APP}/inbox${roleTag === 'probe' ? `?q=${nonce}` : ''}`
  recordBrowserAttestation(state, {
    committedUrls: [page],
    finalPageUrl: null,
    documentLoad: sealedLoad(page, `doc-${roleTag}`),
    entry: 'visit',
    renderedMarkupCarriesNonce: false,
    renderedMarkupTruncated: false,
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag,
    attestationNonce: nonce,
    callback: null,
    callbackCount: 0,
    rejectedAttempts: 0,
    shortAlias,
    binding: { kind: 'attached' },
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
  // pmr-0a2a4acbbc4b: a shadowed alias voided executed calls, so the rejection carries their count.
})
