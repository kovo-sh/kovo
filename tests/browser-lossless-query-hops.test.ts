/**
 * Lossless page hops and attribution beside a hop with no ledger row, hermetic (no Chromium, no network). Real
 * `runDiffArms`, `openPlaywrightRoundRecorder` and round ledger; a page lease is emulated with the live lease's own
 * protocol (every tap call runs in the async context that opened the page). The real-browser loopback of the same rules,
 * vulnerable app and owner-enforced twin, is `1b-subframe-read-ledger-loopback.test.ts`.
 *
 *  REC   a repeated query key keeps every ordered pair and a binary body its exact bytes; the phase settles on them.
 *  BG    an unanswered background read never aborts a phase that has its own write or returned response, and is counted.
 *  FC    an exchange the phase could be about that has no ledger row still fails closed before the probe slot binds.
 */
import assert from 'node:assert/strict'
import { AsyncLocalStorage } from 'node:async_hooks'
import { describe, test } from 'node:test'

import type {
  LiveRoundPendingHop,
  LiveRoundTap,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import type { TappedBody } from '../src/server/boundary/browser/wire-tap-resource-types.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { observedCustodyText } from '../src/server/core/http/body-observation.ts'
import { asRawCallerHeaders as H } from '../src/server/core/http/header-planes.ts'
import {
  bindDiffPageResponse,
  noteDiffArmUnrecordedPageHop,
  runDiffArms,
  type BrowserArmReceiptOf,
  type KovoDiffDeps,
} from '../src/server/verify/coding-prove/prove-diff.ts'
import {
  queryPairsOfPathAndQuery,
  toRbacExchange,
} from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { newRoundPhaseLedger } from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { runTestArms, type TestArms } from './helpers/diff-arms.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'

const APP = 'https://app.example'
const BACKGROUND = 'coding_prove.phase.background_hop_unrecorded.unanswered'
const CANARY = 'canary-7f3a91c2d4'
const PERSONAS = [testProvePersona('owner', 'tenant-a'), testProvePersona('outsider', 'tenant-b')]
const NONE: TappedBody = { kind: 'none' }
/** A binary upload (its first bytes are no UTF-8) that carries the owner's canary. */
const UPLOAD = Buffer.concat([Buffer.from([0xff, 0xfe, 0x00]), Buffer.from(CANARY)])
const BYTES: TappedBody = {
  kind: 'bytes',
  text: UPLOAD.toString('utf8'),
  base64: UPLOAD.toString('base64'),
}

interface HopSpec {
  readonly method?: string
  readonly path: string
  readonly resourceType?: string
  readonly body?: TappedBody
}

let serial = 0

function openRound() {
  const counters: string[] = []
  const core = testProveHostCore({
    ...{ runId: 'run-lossless-hops', targetOrigin: APP, personas: PERSONAS },
    onCounter: name => void counters.push(name),
  })
  const { state } = openRoundSandbox(
    ...([core, 7, 1, { args: {}, oracle: 'xss_stored' }, new Set<string>(), new Map()] as const),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const handle = '__KOVO_MINT_0123456789abcdef__'
  state.mints.set(handle, { kind: 'victimCanary', handle, plaintext: CANARY })
  const tap: LiveRoundTap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
  const bound: ProveSlotMap[] = []
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => (fn as (...a: readonly unknown[]) => unknown)(...args),
    onCounter: name => void counters.push(name),
    bind: slots => void bound.push(slots),
    view: recorded => `${recorded.method} ${recorded.pathAndQuery}`,
    isOwnerCanary: () => false,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => {},
    crossSite: { kind: 'none' },
  }
  const page = (who: string) => {
    const inOpener = AsyncLocalStorage.snapshot()
    const pendingOf = (spec: HopSpec): LiveRoundPendingHop => ({
      url: new URL(spec.path, APP),
      persona: who,
      method: spec.method ?? 'GET',
      headers: H({}),
      body: spec.body ?? NONE,
    })
    return {
      hop: async (spec: HopSpec): Promise<string | null> => {
        const pending = pendingOf(spec)
        const { url, method, headers, body } = pending
        await inOpener(() => tap.beforeSend(pending))
        const sentOrder = tap.tick()
        const exchange = {
          ...{ origin: APP, method, pathAndQuery: spec.path, personaHandle: who, status: 200 },
          ...{ credentialFingerprint: `fp-${who}`, respHeaders: {}, body: 'ok' },
        } as unknown as BrokerExchangeResult
        return inOpener(() =>
          tap.commit({
            ...{ url, exchange, wireView: null, sentOrder, doneOrder: tap.tick() },
            request: { method, headers, body, resourceType: spec.resourceType ?? 'document' },
            ...{ exchangeRef: `ex-${++serial}`, redirectedFrom: null },
          }),
        )
      },
      /** The hop left the host and the broker never answered it. */
      lost: (spec: HopSpec): void =>
        inOpener(() =>
          tap.onUnrecorded({
            ...pendingOf(spec),
            resourceType: spec.resourceType ?? 'fetch',
            sentAtMs: Date.now(),
          }),
        ),
    }
  }
  const diff = (arms: TestArms) => runTestArms(deps, arms)
  const probeBound = () => bound.some(slots => slots.single.probe !== undefined)
  const count = (name: string) => counters.filter(c => c === name).length
  return { state, deps, page, diff, probeBound, count, handle }
}

function returned(id: string | null): object {
  const response = Object.freeze({ status: () => 200 })
  bindDiffPageResponse(response, id)
  return response
}

const isNoLedgerRow = (err: unknown): boolean =>
  err instanceof ProveSandboxApiMisuseError && /no lossless ledger row/.test(err.message)

const POLL = '/api/poll?tag=a&tag=b'

describe('REC: page hops are recorded losslessly', () => {
  test('TP twin: a repeated query key keeps every ordered pair, and the phase settles on that hop', async () => {
    const r = openRound()
    const read = (who: string) => () => r.page(who).hop({ path: '/notes?tag=a&x=1&tag=b' })
    const out = await r.diff({ control: read('owner'), probe: read('outsider') })
    assert.equal(out.probe, 'GET /notes?tag=a&x=1&tag=b')
    assert.ok(r.probeBound())
    const row = r.state.exchanges.at(-1)!
    assert.deepEqual(queryPairsOfPathAndQuery(row.pathAndQuery), [
      ['tag', 'a'],
      ['x', '1'],
      ['tag', 'b'],
    ])
    assert.equal(toRbacExchange(row).path, '/notes?tag=a&x=1&tag=b', 'the kernel sees every value')
    assert.equal(r.count('coding_prove.live_round.repeated_query_recorded'), 2)
    assert.equal(r.count(BACKGROUND), 0)
  })

  test('TP twin: a binary body keeps its exact bytes and its mint handles, and reads as unread text', async () => {
    const r = openRound()
    const upload = (who: string) => () =>
      r.page(who).hop({ method: 'POST', path: '/upload', body: BYTES, resourceType: 'fetch' })
    const out = await r.diff({ control: upload('owner'), probe: upload('outsider') })
    assert.equal(out.probe, 'POST /upload')
    const row = r.state.exchanges.at(-1)!
    assert.ok(Buffer.from(row.wireRequestBody!.bodyBase64!, 'base64').equals(UPLOAD))
    assert.equal(observedCustodyText(row.requestBody!), null, 'only hashed, never a lossy decode')
    assert.ok(!row.rawRequestBody!.includes(CANARY))
    assert.deepEqual(row.usedHandles, [r.handle])
    assert.equal(r.count('coding_prove.live_round.bytes_body_sealed'), 2)
  })

  test('background repeated-key reads beside the write settle on the write', async () => {
    const r = openRound()
    const archive = (who: string) => async () => {
      const page = r.page(who)
      await page.hop({ path: POLL, resourceType: 'xhr' })
      await page.hop({ method: 'POST', path: '/notes/9/archive', resourceType: 'fetch' })
      await page.hop({ path: POLL, resourceType: 'xhr' })
    }
    const out = await r.diff({ control: archive('owner'), probe: archive('outsider') })
    assert.equal(out.probe, 'POST /notes/9/archive')
  })

  test('clean twin: a second write is still ambiguous when its body is binary', async () => {
    const r = openRound()
    const probe = async () => {
      const page = r.page('outsider')
      await page.hop({ method: 'POST', path: '/upload', body: BYTES, resourceType: 'fetch' })
      await page.hop({ method: 'POST', path: '/notes/9/archive', resourceType: 'fetch' })
    }
    await assert.rejects(r.diff({ probe }), /2 state-changing/)
    assert.equal(r.probeBound(), false)
  })
})

describe('BG: an unanswered background read never aborts an attributed phase', () => {
  test('beside the one write, and beside an explicitly returned read; each is counted', async () => {
    const r = openRound()
    const write = async () => {
      const page = r.page('outsider')
      page.lost({ path: '/api/poll' })
      await page.hop({ method: 'POST', path: '/notes/9/archive', resourceType: 'fetch' })
    }
    assert.equal((await r.diff({ probe: write })).probe, 'POST /notes/9/archive')
    assert.equal(r.count(BACKGROUND), 1)
    const read = async () => {
      const page = r.page('outsider')
      const id = await page.hop({ path: '/notes/9' })
      page.lost({ path: '/embed/panel' })
      return returned(id)
    }
    assert.equal((await r.diff({ probe: read })).probe, 'GET /notes/9')
    assert.equal(r.count(BACKGROUND), 2)
  })

  test('a lost GraphQL query by POST is a background read; a lost mutation still refuses', async () => {
    const lostBesideWrite = (query: string) => {
      const r = openRound()
      const probe = async () => {
        const page = r.page('outsider')
        const body: TappedBody = { kind: 'text', text: JSON.stringify({ query }) }
        page.lost({ method: 'POST', path: '/graphql', body })
        await page.hop({ method: 'POST', path: '/notes/9/archive', resourceType: 'fetch' })
      }
      return r.diff({ probe })
    }
    assert.equal((await lostBesideWrite('query { me { id } }')).probe, 'POST /notes/9/archive')
    await assert.rejects(lostBesideWrite('mutation { signOut { id } }'), isNoLedgerRow)
  })

  test("beside a page visit's document, but never when the lost hop is itself a document", async () => {
    const visit: BrowserArmReceiptOf = recorded => ({ kind: 'visit', exchange: recorded[0]! })
    const run = (resourceType: string) => {
      const r = openRound()
      const probe = async () => {
        const page = r.page('outsider')
        page.lost({ path: '/feed', resourceType })
        await page.hop({ path: '/notes/9' })
      }
      return runDiffArms(r.deps, newRoundPhaseLedger(), {
        ...{ setup: null, control: null, readbacks: NO_READBACKS, probe, browserReceipt: visit },
      })
    }
    assert.equal((await run('xhr')).probe, 'GET /notes/9')
    await assert.rejects(run('document'), isNoLedgerRow)
  })
})

describe('FC: a hop the phase could be about with no ledger row fails closed', () => {
  const failsClosed = async (
    act: (page: ReturnType<ReturnType<typeof openRound>['page']>) => Promise<unknown>,
    pattern: (err: unknown) => boolean,
  ) => {
    const r = openRound()
    await assert.rejects(r.diff({ probe: () => act(r.page('outsider')) }), pattern)
    assert.equal(r.probeBound(), false, 'nothing binds')
    assert.equal(r.count(BACKGROUND), 0, 'a refused phase has no background')
  }

  test('its only request, or any write, was never answered', async () => {
    await failsClosed(async page => page.lost({ path: '/notes/9' }), isNoLedgerRow)
    await failsClosed(async page => {
      page.lost({ method: 'DELETE', path: '/api/notes/9' })
      return returned(await page.hop({ path: '/notes/9' }))
    }, isNoLedgerRow)
  })

  test('one recorded read beside a lost one names neither without an explicit return', async () => {
    await failsClosed(
      async page => {
        await page.hop({ path: '/notes/9' })
        page.lost({ path: '/api/notes/9' })
      },
      err => err instanceof ProveSandboxApiMisuseError && /sent 2 requests/.test(err.message),
    )
  })

  test('the returned response itself has no row', async () => {
    await failsClosed(
      async page => {
        await page.hop({ path: '/notes/9' })
        page.lost({ path: '/api/notes/9' })
        return returned(null)
      },
      err => err instanceof ProveSandboxApiMisuseError && /no ledger row for/.test(err.message),
    )
  })

  test('the host refused to send a page request', async () => {
    await failsClosed(async page => {
      noteDiffArmUnrecordedPageHop({ cause: 'withheld' })
      return returned(await page.hop({ path: '/notes/9' }))
    }, isNoLedgerRow)
  })

  test("another user's lost read makes the phase two users' requests", async () => {
    const r = openRound()
    const probe = async () => {
      r.page('owner').lost({ path: '/api/me' })
      await r.page('outsider').hop({ method: 'POST', path: '/notes/9/archive' })
    }
    await assert.rejects(r.diff({ probe }), /an arm is one user's jar/)
    assert.equal(r.probeBound(), false)
  })
})
