/**
 * A hop or page that gets no copy of the app is refused by name (`CopyDialRefusal`), rung 1, `$0`. Each refusal is met on a
 * real round over loopback servers; the lab's checkout is the one scripted edge. For each one:
 *   - the script's own call rejects with the same code and text as ever;
 *   - the original app gets no request that was meant for a copy;
 *   - a cross-origin read whose page it refused proves nothing, and the gap names it; the same read with its page proves.
 * Whole proofs: `header-contract-cors-fork-refusal.test.ts`, `file-boundary-async-fs-snapshot.test.ts` (the held control).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { err, ok } from '../src/server/core/fx/result.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/index.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import {
  copyDialError,
  type CopyDialRefusal,
  proveAutoForkDialOf,
} from '../src/server/verify/coding-prove/prove-auto-fork.ts'
import type { ProveCorsReadPort } from '../src/server/verify/coding-prove/prove-cors-browser-witness.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  openPageDialOf,
  releaseRoundFork,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleCorsRead } from './helpers/cors-read-settlement.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { failureOf } from './helpers/result-arms.ts'
import { loopbackPersonaInfos, startJsonFixture } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE = { handle: 'alice', tenant: 't1', role: 'member', token: 'sess-alice-7d20a4c911' }

/** One open proof round on a forkable target; `second`: a second approved origin, whose pages no copy carries. */
async function roundOf(t: TestContext, { second = false, checkout = true } = {}) {
  const serve = async () => {
    const hops: string[] = []
    const origin = await startJsonFixture(t, [ALICE], ({ method, url }) => {
      hops.push(`${method} ${url.pathname}`)
      return [200, {}]
    })
    return { origin, hops }
  }
  const [live, other] = [await serve(), await serve()]
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'copy-dial-refused',
    targetOrigin: live.origin,
    allowedOrigins: second ? [live.origin, other.origin] : [live.origin],
    personas: loopbackPersonaInfos([ALICE]),
    forkUniverse: {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () =>
          checkout
            ? {
                kind: 'forked',
                fork: {
                  ...{ forkId: 'kovo_fork_0000000000000001', origin: (await serve()).origin },
                  ...{ dbSnapshots: NO_FORK_DB, ...FRESH_FORK_POD, ...FORK_IDLE },
                  fsSentinel: { kind: 'not_armed' },
                  dispose: async () => undefined,
                },
              }
            : { kind: 'unavailable', reason: 'not_started' },
      },
    },
    // The wire edge: a real socket to the universe the hop's own dial names.
    send: async (_persona, req) => {
      const { origin, pathname } = new URL(req.url)
      const res = await fetch(`${req.forkDial?.loopbackOrigin ?? origin}${pathname}`)
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
  const hop = (origin = live.origin) =>
    dispatchExchange(core, state, 'alice', { url: `${origin}/notes` })
  return { live, other, core, state, hop, page: () => openPageDialOf(core, state) }
}

const UNAVAILABLE = 'fork_unavailable'
const UNSUPPORTED = 'fork_scope_unsupported'

interface Case {
  readonly refusal: CopyDialRefusal
  readonly code: typeof UNAVAILABLE | typeof UNSUPPORTED
  readonly text: RegExp
  readonly meet: (t: TestContext) => Promise<{
    readonly round: Awaited<ReturnType<typeof roundOf>>
    readonly refused: Awaited<ReturnType<typeof openPageDialOf | typeof proveAutoForkDialOf>>
  }>
}

const CASES: readonly Case[] = [
  {
    refusal: { kind: 'no_copy', failure: { kind: 'refused', refusal: 'not_started' } },
    code: UNAVAILABLE,
    text: /^user\.fetch: fork_unavailable — not_started\. Usage: user\.fetch\(\.\.\.\) in a proof round/,
    meet: async t => {
      const round = await roundOf(t, { checkout: false })
      return { round, refused: await round.page() }
    },
  },
  {
    refusal: { kind: 'copy_given_back', round: 'proof' },
    code: UNAVAILABLE,
    text: /^user\.fetch: fork_unavailable — the round already released its fork universe\. Usage: /,
    meet: async t => {
      const round = await roundOf(t)
      await releaseRoundFork(round.state, round.core)
      return { round, refused: await round.page() }
    },
  },
  {
    refusal: { kind: 'live_sensor' },
    code: UNSUPPORTED,
    text: /^user\.fetch: fork_scope_unsupported — only the live target feeds the sensor/,
    meet: async t => {
      const round = await roundOf(t)
      await round.hop()
      round.state.oobMints.push({} as (typeof round.state.oobMints)[number])
      return { round, refused: await round.page() }
    },
  },
  {
    refusal: { kind: 'race_needs_copies' },
    code: UNAVAILABLE,
    text: /^kovo\.probe: fork_unavailable — this round runs on the live target, but the target can be forked/,
    meet: async t => {
      const round = await roundOf(t)
      round.state.fork.raceTwins = { kind: 'off_target', replayable: false }
      return { round, refused: await round.page() }
    },
  },
  {
    refusal: { kind: 'other_address' },
    code: UNSUPPORTED,
    text: /^kovo\.fork: fork_scope_unsupported — a fork universe serves only the canonical target origin/,
    meet: async t => {
      const round = await roundOf(t, { second: true })
      await round.hop()
      const refused = await proveAutoForkDialOf(round.core, round.state, round.other.origin)
      await assert.rejects(round.hop(round.other.origin), /fork_scope_unsupported/)
      return { round, refused }
    },
  },
  {
    refusal: { kind: 'copy_left' },
    code: UNSUPPORTED,
    text: /^kovo\.fork: fork_scope_unsupported — this round ran on a fork universe: no later hop/,
    meet: async t => {
      const round = await roundOf(t)
      await round.hop()
      await releaseRoundFork(round.state, round.core)
      return { round, refused: await round.page() }
    },
  },
  {
    refusal: { kind: 'round_on_copy', entry: 'a browser page' },
    code: UNSUPPORTED,
    text: /^a browser page: fork_scope_unsupported — this round's user\.fetch hops run on its disposable fork/,
    meet: async t => {
      const round = await roundOf(t, { second: true })
      await round.hop()
      return { round, refused: await round.page() }
    },
  },
  {
    refusal: { kind: 'scope_on_copy', entry: 'a browser page' },
    code: UNSUPPORTED,
    text: /^a browser page: fork_scope_unsupported — no fork of this target carries it/,
    meet: async t => {
      const round = await roundOf(t, { second: true })
      await round.hop()
      await releaseRoundFork(round.state, round.core)
      return { round, refused: await round.page() }
    },
  },
]

const CANARY = 'https://canary.kovo.invalid'
/** Alice's private page as the host recorded it: the kernel asks only for the browser's own read of it. */
function corsArms() {
  const arm = (principal: string, status: number, body: object) =>
    sealWitnessedWireExchange({
      hostWitness: createHostVerifiedExchangeWitness(`ex-${principal}`, 'broker_transcript'),
      ...{ seq: status, origin: 'http://localhost:4100', method: 'GET', path: '/api/me' },
      ...{ status, principal, credentialFingerprint: status === 200 ? 'fp-alice' : null },
      requestHeaders: { origin: CANARY, ...(status === 200 ? { cookie: 'sid=alice-1' } : {}) },
      requestBody: '',
      responseHeaders: {
        'content-type': 'application/json',
        'access-control-allow-origin': CANARY,
        'access-control-allow-credentials': 'true',
      },
      responseBody: JSON.stringify(body),
    })
  return {
    canaryOrigin: CANARY,
    victimRead: arm('alice', 200, PROFILE),
    anonControl: arm('anonymous', 401, { error: 'login required' }),
  }
}
const PROFILE = { email: 'alice.private@corp.test', plan: 'enterprise-annual' }

/** The browser check of one read, its page served by `universeOf`. */
async function corsRead(universeOf: Parameters<typeof settleCorsRead>[3]) {
  let reads = 0
  const crossOriginRead: ProveCorsReadPort = {
    kind: 'bound',
    read: async () => {
      reads += 1
      return {
        ...{ kind: 'read', status: 200, contentType: 'application/json' },
        ...{ body: JSON.stringify(PROFILE), seededCookies: 1, attachedCookies: 1 },
        initiator: { kind: 'canary', origin: requireCanonicalOrigin(CANARY) },
      }
    },
  }
  const core = {
    browser: {
      kind: 'bound' as const,
      forRound: () => assert.fail('no page is driven here'),
      crossOriginRead,
      crossSite: { kind: 'unavailable' as const, reason: 'test_no_cross_site' },
    },
    onCounter: () => undefined,
    originQuiesce: { kind: 'unavailable' as const, reason: 'test_no_round_custody' },
  }
  const state = {
    ...{ signal: AbortSignal.timeout(5_000), session: 'r1:1', caller: RUN_SESSION_CALLER },
  }
  return { ...(await settleCorsRead(core, state, corsArms(), universeOf)), reads: () => reads }
}

describe('each refusal of a copy', () => {
  for (const { refusal, code, text, meet } of CASES)
    it(`${refusal.kind}: named, the same text for the script, no request to the original, no finding`, async t => {
      const { round, refused } = await meet(t)
      assert.deepEqual(failureOf(refused), refusal)
      const thrown = copyDialError(refusal)
      assert.equal(thrown.reasonCode, code)
      assert.match(thrown.message, text)
      // Whatever the round still sends after it stays off the original app, too.
      await Promise.allSettled([round.hop()])
      assert.deepEqual([round.live.hops, round.other.hops], [[], []])

      const { verdict, witnessGap, reads } = await corsRead(async () => err(refusal))
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.rejectedBy, 'cors_browser_witness_missing')
      assert.equal(
        witnessGap,
        `host browser witness: cors_browser_page_refused (${thrown.message})`,
      )
      assert.equal(reads(), 0)
    })

  it('twin: the same read whose page opens is confirmed', async () => {
    const { verdict, reads } = await corsRead(async () => ok(CANONICAL_LOGIN))
    assert.equal(verdict.confirmed, true, JSON.stringify(verdict))
    assert.equal(reads(), 1)
  })
})
