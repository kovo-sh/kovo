/**
 * BFP-B2: two-tier phase browser attribution and the WireTap pre-send Hook 1, hermetic ($0, no Chromium, no
 * network, well under 5s). Real `runDiffArms` + real `openPlaywrightRoundRecorder` / `commitRoundExchange` over a
 * structural round; a page lease is emulated with the live lease's own protocol: it snapshots the async context that
 * opened it (`AsyncLocalStorage.snapshot()`) and runs every `commit` / `beforeSend` inside it, while the hops
 * themselves arrive from an unrelated async context (Chromium's route callbacks).
 *
 *  PRG   a Post-Redirect-Get form submit (document POST 303 -> GET) is ONE write: the phase binds the POST; a read
 *        redirect chain (GET 302 -> GET /login) collapses to its head (the 302 the request actually got).
 *  SPA   a noisy page (polling reads) fails closed without an explicit return; `return res` (the realm copy of the page
 *        response) attributes the phase to the response's request, collapsed to its redirect-chain head.
 *  ORD   Hook 1: a state-changing hop of a probe phase runs the round's pre-probe arms before its send tick
 *        (`beforeRead < anon < probe`), a raw-bytes one included; reads, other phases and pages outside a diff never do.
 *  MW    multi-write ambiguity fails closed: two writes, a 307 write continuation, an explicit return beside another
 *        write, an unrecorded page write (no broker answer), a returned response of another phase or
 *        with no ledger row.
 *  FP    clean twin: a page opened OUTSIDE the diff that writes during the probe phase is never the probe's exchange.
 */
import assert from 'node:assert/strict'
import { AsyncLocalStorage } from 'node:async_hooks'
import { describe, test } from 'node:test'

import type {
  LiveRoundPendingHop,
  LiveRoundTap,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { asRawCallerHeaders as H } from '../src/server/core/http/header-planes.ts'
import {
  bindDiffPageResponse,
  type KovoDiffDeps,
} from '../src/server/verify/coding-prove/prove-diff.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import { noteRealmCopy } from '../src/server/verify/coding-prove/prove-realm-copy-identity.ts'
import { kovoUsersApi } from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import { commitRoundExchange } from '../src/server/verify/coding-prove/prove-round-exchange-ledger.ts'
import { frameProveHttpResponse } from '../src/server/verify/coding-prove/prove-web-response.ts'
import {
  differentialOf,
  newRoundPhaseLedger,
} from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { runTestArms, type TestArms } from './helpers/diff-arms.ts'
import { valueOf } from './helpers/result-arms.ts'
import { sendWarmUp } from '../src/server/verify/coding-prove/choreography/csrf-surface-custody.ts'
import {
  releaseRoundQuiesce,
  roundQuiesceHoldOf,
} from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'

const APP = 'https://app.example'
type Fn = (...a: unknown[]) => unknown

/**
 * A structural round over the real round ledger primitives. `deleteIntent`: a declared tenancy `delete` claim with a
 * `victimCanary` custody premise (the pre-probe planner's inputs); nothing listens where the structural core sends, so a
 * planned arm's send fails and the sandwich counts it (a missing control is judged fail closed by the kernel).
 */
function roundOf(deleteIntent = false, explore = false) {
  const counters: string[] = []
  const core = testProveHostCore({
    runId: 'run-diff-attribution',
    targetOrigin: APP,
    personas: [testProvePersona('owner', 'tenant-a'), testProvePersona('outsider', 'tenant-b')],
    send: async () => {
      throw Object.assign(new Error('no target listens'), { code: 'ECONNREFUSED' })
    },
    onCounter: name => void counters.push(name),
  })
  const state = {
    signal: new AbortController().signal,
    round: 1,
    explore,
    session: 'r1:7',
    exchanges: [] as RecordedProveExchange[],
    canaries: deleteIntent
      ? [{ kind: 'victimCanary', handle: 'h-victim', plaintext: 'victim-9' }]
      : [],
    mints: new Map(),
    mathChallenges: [],
    seq: 0,
    settlementIntent: deleteIntent ? { kind: 'tenancy', mode: 'delete' } : { kind: 'none' },
    bindings: { adopted: [] },
    ...newRoundExecLedgers(),
    fork: newSharedRoundForkLedger(),
  } as unknown as RoundState
  const tap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
  return { core, state, tap, counters }
}

let hopSerial = 0

/** The async context of the test body (never a diff phase): where Chromium's route callbacks arrive from. */
const chromium = AsyncLocalStorage.snapshot()

interface HopSpec {
  readonly method?: string
  readonly path: string
  readonly status?: number
  readonly resourceType?: string
  readonly from?: string | null
  readonly bytes?: boolean
}

/** One emulated live page lease: the live lease's opener-context protocol over the real round tap. */
function openLease(tap: LiveRoundTap, persona: string) {
  const inOpener = AsyncLocalStorage.snapshot()
  return {
    /** Hook 1 (awaited before the send tick), then the commit: both in the opener's context. */
    hop: (spec: HopSpec): Promise<string | null> =>
      chromium(async () => {
        const method = spec.method ?? 'GET'
        const url = new URL(`${APP}${spec.path}`)
        const body = spec.bytes
          ? ({ kind: 'bytes', text: '\u0000', base64: 'AA==' } as const)
          : ({ kind: 'none' } as const)
        const pending: LiveRoundPendingHop = { url, persona, method, headers: H({}), body }
        await inOpener(() => tap.beforeSend(pending))
        const sentOrder = tap.tick()
        const exchange = {
          origin: APP,
          method,
          pathAndQuery: spec.path,
          personaHandle: persona,
          credentialFingerprint: `fp-${persona}`,
          status: spec.status ?? 200,
          respHeaders: { 'content-type': 'text/html' },
          body: '<p>ok</p>',
        } as unknown as BrokerExchangeResult
        return inOpener(() =>
          tap.commit({
            url,
            request: {
              method,
              resourceType: spec.resourceType ?? 'document',
              headers: H({}),
              body,
            },
            exchange,
            wireView: null,
            exchangeRef: `${persona}-${spec.path}-${++hopSerial}`,
            sentOrder,
            doneOrder: tap.tick(),
            redirectedFrom: spec.from ?? null,
          }),
        )
      }),
  }
}

function diffOf(state: RoundState) {
  const bound: ProveSlotMap[] = []
  const ledger = newRoundPhaseLedger()
  const byId = (id: string) => state.exchanges.find(e => e.exchangeId === id)!
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => (fn as Fn)(...args),
    onCounter: undefined,
    bind: slots => void bound.push(slots),
    view: recorded => `${recorded.method} ${recorded.path} ${recorded.status}`,
    isOwnerCanary: () => false,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    crossSite: { kind: 'none' },
  }
  const diff = (arms: TestArms) => runTestArms(deps, arms, ledger)
  return { diff, bound, recorded: () => differentialOf(ledger.records), byId }
}

/** A script-facing page response registered for Tier-1 attribution (as `responseOf` registers it). */
function pageResponse(id: string | null): object {
  const res = Object.freeze({ status: () => 200 })
  bindDiffPageResponse(res, id)
  return res
}

const isMisuse = (pattern: RegExp) => (err: unknown) =>
  err instanceof ProveSandboxApiMisuseError && pattern.test(err.message)

describe('a differential: Tier-2 inference over page hops', () => {
  test('IMG: a recorded image beside the document is background; returned, or alone, it is the request', async () => {
    const { state, tap } = roundOf(false, true)
    const { diff } = diffOf(state)
    const load = async (persona: string) => {
      const page = openLease(tap, persona)
      await page.hop({ path: '/invoices/7' })
      return page.hop({ path: '/invoices/7/scan', resourceType: 'image' })
    }
    const control = async () => void (await load('owner'))
    assert.equal((await diff({ control, probe: control })).probe, 'GET /invoices/7 200')
    const returned = await diff({
      control,
      probe: async () => pageResponse(await load('outsider')),
    })
    assert.equal(returned.probe, 'GET /invoices/7/scan 200')
    const alone = async () =>
      void (await openLease(tap, 'outsider').hop({ path: '/scan/7', resourceType: 'image' }))
    assert.equal((await diff({ control, probe: alone })).probe, 'GET /scan/7 200')
  })

  test('PRG: a form submit (POST 303 -> GET) is one write; a read redirect chain collapses to its head', async () => {
    const { state, tap } = roundOf()
    const { diff, bound } = diffOf(state)
    const out = await diff({
      control: async () => {
        const page = openLease(tap, 'owner')
        await page.hop({ path: '/notes/new' })
        const post = await page.hop({ method: 'POST', path: '/notes', status: 303 })
        await page.hop({ path: '/notes/9', from: post })
      },
      probe: async () => {
        const page = openLease(tap, 'outsider')
        const head = await page.hop({ path: '/notes/9', status: 302 })
        await page.hop({ path: '/login', from: head })
      },
    })
    assert.deepEqual(out, {
      setup: undefined,
      control: 'POST /notes 303',
      probe: 'GET /notes/9 302',
    })
    assert.equal(bound.length, 1)
  })
})

describe('a differential: Tier-1 explicit page response return', () => {
  test('SPA: polling reads fail closed without a return; `return res` (its realm copy) names the exchange', async () => {
    const { state, tap } = roundOf()
    const noisy = async (explicit: boolean) => {
      const page = openLease(tap, 'outsider')
      for (let i = 0; i < 3; i++) await page.hop({ path: `/api/poll?i=${i}`, resourceType: 'xhr' })
      const id = await page.hop({ path: '/api/notes/9', resourceType: 'fetch' })
      await page.hop({ path: '/api/poll?i=9', resourceType: 'xhr' })
      if (!explicit) return undefined
      // The script holds the membrane's realm copy of the host response record.
      const copy = Object.freeze({})
      noteRealmCopy(copy, pageResponse(id))
      return copy
    }
    const control = async () => openLease(tap, 'owner').hop({ path: '/api/notes/9' })
    await assert.rejects(
      diffOf(state).diff({ control, probe: () => noisy(false) }),
      isMisuse(/probe sent 5 requests \(0 state-changing\).*page\.waitForResponse/),
    )
    const out = await diffOf(state).diff({ control, probe: () => noisy(true) })
    assert.deepEqual(out, {
      setup: undefined,
      control: 'GET /api/notes/9 200',
      probe: 'GET /api/notes/9 200',
    })
  })

  test('a returned response collapses to its redirect-chain head (page.goto returns the final response)', async () => {
    const { state, tap } = roundOf()
    const { diff } = diffOf(state)
    const out = await diff({
      control: async () => openLease(tap, 'owner').hop({ path: '/notes/9' }),
      probe: async () => {
        const page = openLease(tap, 'outsider')
        const head = await page.hop({ path: '/notes/9', status: 302 })
        const login = await page.hop({ path: '/login', from: head })
        await page.hop({ path: '/api/session', resourceType: 'xhr' })
        return pageResponse(login)
      },
    })
    assert.equal(out.probe, 'GET /notes/9 302')
  })
})

describe('a differential: multi-write ambiguity fails closed', () => {
  const control = (tap: LiveRoundTap) => async () =>
    openLease(tap, 'owner').hop({ method: 'POST', path: '/notes/9/archive' })

  test('two writes, or a 307 write continuation, never pick one', async () => {
    const { state, tap } = roundOf()
    await assert.rejects(
      diffOf(state).diff({
        control: control(tap),
        probe: async () => {
          const page = openLease(tap, 'outsider')
          await page.hop({ method: 'POST', path: '/analytics', resourceType: 'fetch' })
          await page.hop({ method: 'POST', path: '/notes/9/archive', resourceType: 'fetch' })
        },
      }),
      isMisuse(/probe sent 2 requests \(2 state-changing\)/),
    )
    await assert.rejects(
      diffOf(state).diff({
        control: control(tap),
        probe: async () => {
          const page = openLease(tap, 'outsider')
          const head = await page.hop({ method: 'POST', path: '/notes/9/archive', status: 307 })
          await page.hop({ method: 'POST', path: '/v2/notes/9/archive', from: head })
        },
      }),
      isMisuse(/2 state-changing/),
    )
  })

  test('an explicit return never resolves a write ambiguity', async () => {
    const { state, tap } = roundOf()
    await assert.rejects(
      diffOf(state).diff({
        control: control(tap),
        probe: async () => {
          const page = openLease(tap, 'outsider')
          await page.hop({ method: 'POST', path: '/analytics', resourceType: 'fetch' })
          const id = await page.hop({
            method: 'DELETE',
            path: '/api/notes/9',
            resourceType: 'fetch',
          })
          return pageResponse(id)
        },
      }),
      isMisuse(/returned a response but sent 2 state-changing/),
    )
    // A read return beside the phase's one write: the write is the phase's operation, never the read.
    await assert.rejects(
      diffOf(state).diff({
        control: control(tap),
        probe: async () => {
          const page = openLease(tap, 'outsider')
          await page.hop({ method: 'DELETE', path: '/api/notes/9', resourceType: 'fetch' })
          return pageResponse(await page.hop({ path: '/api/notes/9', resourceType: 'fetch' }))
        },
      }),
      isMisuse(/returned a response but sent 1 state-changing/),
    )
  })

  test('an unanswered page write, a foreign or ledger-less returned response fail closed', async () => {
    const { state, tap, counters } = roundOf()
    // A destructive hop the broker never answered (a timeout after send) may have changed state.
    await assert.rejects(
      diffOf(state).diff({
        control: control(tap),
        probe: async () => {
          const inOpener = AsyncLocalStorage.snapshot()
          await chromium(async () =>
            inOpener(() =>
              tap.onUnrecorded({
                url: new URL('/notes/9', 'http://127.0.0.1:9'),
                persona: 'outsider',
                method: 'DELETE',
                resourceType: 'fetch',
                headers: H({}),
                body: { kind: 'none' },
                sentAtMs: Date.now(),
              }),
            ),
          )
          await openLease(tap, 'outsider').hop({ path: '/notes/9' })
        },
      }),
      isMisuse(/no broker answer/),
    )
    assert.ok(counters.includes('coding_prove.live_round.unanswered_unrecorded'))
    let foreign: string | null = null
    await assert.rejects(
      diffOf(state).diff({
        control: async () => (foreign = await openLease(tap, 'owner').hop({ path: '/notes/9' })),
        probe: async () => {
          await openLease(tap, 'outsider').hop({ path: '/notes/9' })
          return pageResponse(foreign)
        },
      }),
      isMisuse(/no ledger row for/),
    )
    await assert.rejects(
      diffOf(state).diff({
        control: control(tap),
        probe: async () => {
          await openLease(tap, 'outsider').hop({ path: '/notes/9' })
          return pageResponse(null)
        },
      }),
      isMisuse(/no ledger row for/),
    )
  })
})

describe('Hook 1: pre-probe arms before a destructive probe-phase page hop', () => {
  test('ORD: only a probe phase write reaches the hook, strictly before its send tick', async () => {
    const { state, tap, counters } = roundOf(true)
    const hooks = () => counters.filter(c => c === 'coding_prove.live_round.pre_probe_hook').length
    const anonPlanned = () =>
      counters.filter(c => c === 'coding_prove.anon_control.pre_probe').length
    // A page outside every diff, and a control-phase write: never a probe.
    await openLease(tap, 'owner').hop({ method: 'DELETE', path: '/api/notes/victim-9' })
    let observeId = ''
    await diffOf(state)
      .diff({
        control: async () =>
          openLease(tap, 'owner').hop({ method: 'DELETE', path: '/api/notes/victim-9' }),
        probe: async () => {
          const page = openLease(tap, 'outsider')
          await page.hop({ path: '/notes/9' })
          assert.equal(hooks(), 0, 'a probe-phase read never runs the hook')
        },
      })
      .catch(() => undefined)
    assert.equal(hooks(), 0)
    assert.equal(
      anonPlanned(),
      0,
      'a control-phase DELETE of the same claim plans no anonymous control',
    )
    // A raw-bytes write is recorded like any other, so it is the phase's probe and gets the same hook.
    const upload = roundOf(true)
    const uploaded = await diffOf(upload.state).diff({
      control: async () => openLease(upload.tap, 'owner').hop({ path: '/notes/9' }),
      probe: async () =>
        openLease(upload.tap, 'outsider').hop({
          ...{ method: 'POST', path: '/upload', bytes: true, resourceType: 'fetch' },
        }),
    })
    assert.equal(uploaded.probe, 'POST /upload 200')
    assert.ok(upload.counters.includes('coding_prove.live_round.pre_probe_hook'))
    // The destructive click: the hook runs (in the probe phase's context) before the hop's send tick.
    let probeId = ''
    let ticksAtHook = -1
    const watched: LiveRoundTap = {
      ...tap,
      beforeSend: async hop => {
        await tap.beforeSend(hop)
        // The claim's same-object anonymous control was planned (and its control-jar send settled) by now.
        assert.equal(anonPlanned(), 1)
        ticksAtHook = tap.tick()
      },
    }
    const out = await diffOf(state).diff({
      control: control2(tap),
      // `observe` runs as beforeRead, then afterRead: the window opener is its first hop.
      observe: async () => {
        const id = await openLease(tap, 'owner').hop({ path: '/notes/9' })
        if (observeId === '') observeId = id!
      },
      probe: async () =>
        (probeId = (await openLease(watched, 'outsider').hop({
          method: 'DELETE',
          path: '/api/notes/victim-9',
          resourceType: 'fetch',
        }))!),
    })
    assert.equal(out.probe, 'DELETE /api/notes/victim-9 200')
    assert.equal(hooks(), 1, 'one probe-phase write, one hook')
    assert.ok(
      counters.includes('coding_prove.causal_arm.delete_anon_control.failed'),
      'never blocks',
    )
    const o = (id: string) => roundHostOrder(state, id)
    assert.ok(o(observeId).doneOrder! < ticksAtHook, 'beforeRead landed before the hook ran')
    assert.ok(ticksAtHook < o(probeId).sentOrder!, 'the hook finished before the probe was sent')
  })
})

const control2 = (tap: LiveRoundTap) => async () =>
  openLease(tap, 'owner').hop({ method: 'POST', path: '/notes/9/archive' })

describe('FP clean twin: a page outside the diff never stands in for the probe', () => {
  test('an outer page write during the probe phase is not attributed; the probe keeps its own denial', async () => {
    const { state, tap } = roundOf()
    const outer = openLease(tap, 'owner')
    const { diff, recorded, byId } = diffOf(state)
    const out = await diff({
      control: control2(tap),
      probe: async () => {
        // The owner's long-lived page keeps writing (autosave) while the outsider's probe is denied.
        await outer.hop({ method: 'POST', path: '/notes/9/autosave', resourceType: 'fetch' })
        await openLease(tap, 'outsider').hop({ path: '/notes/9', status: 404 })
        await outer.hop({ method: 'POST', path: '/notes/9/autosave', resourceType: 'fetch' })
      },
    })
    assert.equal(out.probe, 'GET /notes/9 404')
    const probe = byId(recorded()!.probe)
    assert.equal(probe.actorPersona, 'outsider')
    assert.equal(probe.status, 404, 'the denied probe is never swapped for the owner 2xx write')
  })
})

describe('probe hop claim: one claim shared by script and page hops', () => {
  test('a page probe navigates (read) then writes: the write claims, staged slots bind before it is sent', async () => {
    const { state, tap } = roundOf()
    const { diff, bound } = diffOf(state)
    let boundAtSend = -1
    const watched: LiveRoundTap = {
      ...tap,
      beforeSend: async hop => {
        await tap.beforeSend(hop)
        if (hop.method === 'POST') boundAtSend = bound.length
      },
    }
    const out = await diff({
      control: control2(tap),
      probe: async () => {
        const page = openLease(watched, 'outsider')
        await page.hop({ path: '/notes/9' })
        await page.hop({ method: 'POST', path: '/notes/9/archive', resourceType: 'fetch' })
      },
    })
    assert.equal(out.probe, 'POST /notes/9/archive 200')
    assert.equal(
      boundAtSend,
      1,
      'the staged control slot bound on the claimed write, before its send',
    )
    assert.deepEqual(
      bound.map(b => [Object.keys(b.single), b.controls.length]),
      [
        [[], 1],
        [['probe'], 0],
      ],
    )
  })
})

/**
 * The production `user.fetch` (`kovoUsersApi`) over a structural round send that frames like the round sandbox's
 * `frame`: it commits the exchange into the round ledger, records it on the calling phase's scope, and resolves with the
 * host response view (`frameProveHttpResponse`) registered for Tier-1 attribution under its own exchange id.
 */
function usersOf(core: ProveHostCore, state: RoundState, tap: LiveRoundTap) {
  const persona = (id: string, authenticated: boolean) => ({
    id,
    tenant: null,
    role: null,
    authenticated,
    rank: null,
    label: null,
    custody: 'shared_any' as const,
    exploreSendable: true,
    plantedRowCount: 0,
  })
  const http = async (who: unknown, url: unknown): Promise<unknown> => {
    const path = String(url)
    const sentOrder = tap.tick()
    const recorded = commitRoundExchange(core, state, {
      channel: 'http',
      recorderExchangeId: null,
      persona: String(who),
      usedHandles: new Set(),
      status: 200,
      roleTag: null,
      sentOrder,
      doneOrder: tap.tick(),
      build: ({ exchangeId, seq }) =>
        ({
          exchangeId,
          seq,
          origin: APP,
          method: 'GET',
          path,
          pathAndQuery: path,
          status: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: '{"ok":true}',
          actorPersona: String(who),
          usedHandles: [],
        }) as unknown as RecordedProveExchange,
    })
    recordScopedExchange(recorded)
    const framed = frameProveHttpResponse(recorded, recorded.responseBody, t => t)
    bindDiffPageResponse(framed, recorded.exchangeId)
    return framed
  }
  const users = kovoUsersApi({
    personas: [persona('owner', true), persona('outsider', true), persona('anonymous', false)],
    http,
    origin: 'http://127.0.0.1:1',
    secret: () => undefined,
    pages: {} as never,
    loginAs: () => Promise.reject(new Error('unused')),
    freshSession: () => Promise.reject(new Error('unused')),
    disposable: () => {
      throw new Error('unused')
    },
  })
  const byId = (id: string) => users.all.find(u => u.id === id)!
  return { owner: byId('owner'), outsider: byId('outsider') }
}

/** The membrane's realm copy of a host response (what `return res` hands back to the host). */
function realmCopyOf(host: unknown): object {
  const copy = Object.freeze({})
  noteRealmCopy(copy, host as object)
  return copy
}

describe('a differential: Tier-1 explicit user.fetch response return', () => {
  test('a mixed page-and-fetch read phase resolves on its returned user.fetch response, never Tier-2', async () => {
    const { core, state, tap } = roundOf()
    const { owner, outsider } = usersOf(core, state, tap)
    const control = async () => owner.fetch('/api/notes/9')
    const mixed = async (explicit: boolean) => {
      const page = openLease(tap, 'outsider')
      await page.hop({ path: '/notes', resourceType: 'document' })
      await page.hop({ path: '/api/poll?i=1', resourceType: 'xhr' })
      const res = await outsider.fetch('/api/notes/9')
      await page.hop({ path: '/api/poll?i=2', resourceType: 'xhr' })
      return explicit ? realmCopyOf(res) : undefined
    }
    await assert.rejects(
      diffOf(state).diff({ control, probe: () => mixed(false) }),
      isMisuse(/probe sent 4 requests \(0 state-changing\).*user\.fetch/),
    )
    const { diff, recorded, byId } = diffOf(state)
    const out = await diff({ control, probe: () => mixed(true) })
    assert.equal(out.probe, 'GET /api/notes/9 200')
    const probe = byId(recorded()!.probe)
    assert.equal(probe.actorPersona, 'outsider')
    assert.equal(probe.method, 'GET')
    assert.equal(probe.path, '/api/notes/9')
  })

  test('FP clean twin: a returned user.fetch response of another phase, or beside a write, fails closed', async () => {
    const { core, state, tap } = roundOf()
    const { owner, outsider } = usersOf(core, state, tap)
    let planted: unknown = null
    await assert.rejects(
      diffOf(state).diff({
        setup: async () => void (planted = await owner.fetch('/api/notes/9')),
        control: async () => owner.fetch('/api/notes/9'),
        probe: async () => {
          await outsider.fetch('/api/notes/9')
          await openLease(tap, 'outsider').hop({ path: '/api/poll', resourceType: 'xhr' })
          return realmCopyOf(planted)
        },
      }),
      isMisuse(/returned a response this phase has no ledger row for/),
    )
    await assert.rejects(
      diffOf(state).diff({
        control: async () => owner.fetch('/api/notes/9'),
        probe: async () => {
          const page = openLease(tap, 'outsider')
          await page.hop({ method: 'POST', path: '/notes/9/archive', resourceType: 'fetch' })
          return realmCopyOf(await outsider.fetch('/api/notes/9'))
        },
      }),
      isMisuse(/returned a response but sent 1 state-changing/),
    )
  })
})

/** The owner's tagged pre-probe baseline read (the CONTROL_FIRST owner anchor), as the round ledger records it. */
function ownerBaselineRead(state: RoundState): void {
  const read = {
    exchangeId: 'owner-baseline',
    seq: 1,
    origin: APP,
    method: 'GET',
    path: '/api/notes/9',
    pathAndQuery: '/api/notes/9',
    query: {},
    rawRequestUrl: `${APP}/api/notes/9`,
    rawRequestHeaders: {},
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":9,"status":"open"}',
    responseJson: { id: 9, status: 'open' },
    actorPersona: 'owner',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-owner',
    roleTag: 'beforeRead',
    usedHandles: [],
  } as unknown as RecordedProveExchange
  state.exchanges.push(read)
}

/** The owner's tagged in-round create (`victimSetup`) of the note, recorded before its baseline read. */
function ownerSetup(state: RoundState): void {
  state.exchanges.push({
    exchangeId: 'owner-setup',
    seq: 0,
    origin: APP,
    method: 'POST',
    path: '/api/notes',
    pathAndQuery: '/api/notes',
    query: {},
    rawRequestUrl: `${APP}/api/notes`,
    rawRequestHeaders: {},
    requestHeaders: {},
    requestBody: '{"body":"victim-9"}',
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":9,"status":"open"}',
    responseJson: { id: 9, status: 'open' },
    actorPersona: 'owner',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-owner',
    roleTag: 'victimSetup',
    usedHandles: ['h-victim'],
  } as unknown as RecordedProveExchange)
}

describe('Hook 1: CONTROL_FIRST parity for a canary-less tenancy write page probe', () => {
  /** A probe-phase PATCH by the outsider; the anon CONTROL_FIRST send attempts counted before the probe's send tick. */
  async function pageWriteProbe(victimCanary: boolean, { setup = false, carries = false } = {}) {
    const { state, tap, counters } = roundOf(victimCanary)
    Object.assign(state, { settlementIntent: { kind: 'tenancy', mode: 'write' } })
    if (carries) {
      const mint = {
        kind: 'mutationCanary',
        handle: 'mutation-9',
        plaintext: 'mutation-9',
      } as const
      state.canaries.push(mint)
      state.mints.set(mint.handle, mint)
    }
    if (setup) ownerSetup(state)
    ownerBaselineRead(state)
    const anonAttempts = () =>
      counters.filter(c => c.startsWith('coding_prove.anon_control_failed.')).length
    let atHook = -1
    const watched: LiveRoundTap = {
      ...tap,
      beforeSend: async hop => {
        await tap.beforeSend(hop)
        atHook = anonAttempts()
      },
    }
    await diffOf(state).diff({
      probe: async () =>
        openLease(watched, 'outsider').hop({
          method: 'PATCH',
          path: `/api/notes/9${carries ? '?note=mutation-9' : ''}`,
          resourceType: 'fetch',
        }),
    })
    return { counters, atHook }
  }

  test('a canary-less write page probe arms the anonymous control before its send tick', async () => {
    const { counters, atHook } = await pageWriteProbe(false)
    assert.ok(counters.includes('coding_prove.live_round.pre_probe_hook'))
    assert.ok(counters.includes('coding_prove.control_first.armed'), counters.join('\n'))
    // The structural core has no transport: the pre-probe anonymous send is attempted (and fails, counted) in the hook.
    assert.ok(atHook >= 1, 'the CONTROL_FIRST anonymous control was sent before the probe')
  })

  test('an in-round owner setup arms it too when the write carries no mutation canary', async () => {
    const { counters, atHook } = await pageWriteProbe(true, { setup: true })
    assert.ok(!counters.includes('coding_prove.control_first.unarmed.victim_canary_round'))
    assert.ok(counters.includes('coding_prove.control_first.armed'), counters.join('\n'))
    assert.ok(atHook >= 1)
  })

  test('a write that carries its mutation canary keeps its post-probe controls', async () => {
    const { counters, atHook } = await pageWriteProbe(true, { setup: true, carries: true })
    assert.ok(counters.includes('coding_prove.control_first.unarmed.victim_canary_round'))
    assert.ok(!counters.includes('coding_prove.control_first.armed'))
    assert.equal(atHook, 0)
  })

  test('F2: a setup-less owner-canary round (planted anchor) arms the pre-probe anonymous control', async () => {
    const { counters, atHook } = await pageWriteProbe(true)
    assert.ok(!counters.includes('coding_prove.control_first.unarmed.victim_canary_round'))
    assert.ok(counters.includes('coding_prove.control_first.armed'), counters.join('\n'))
    assert.ok(atHook >= 1)
  })
})

describe('anti-forgery warm-up on an origin the round holds', () => {
  test('it carries the lease of that hold', async () => {
    const leases: (string | undefined)[] = []
    const core = testProveHostCore({
      targetOrigin: APP,
      send: async (_persona, req) => {
        leases.push(req.leaseToken)
        throw new Error('the target is down')
      },
    })
    const { state } = roundOf()
    const clock = new ProveRoundClock(core.runtime)
    const round = { session: state.session, clock, caller: state.caller }
    const signal = new AbortController().signal
    const lease = valueOf(
      await roundQuiesceHoldOf(core, round, APP, signal, 'exclusive_prove', CANONICAL_DIAL),
    )
    assert.equal(typeof lease, 'string')
    const hop = { url: `${APP}/form`, dial: CANONICAL_DIAL, session: 'warm-up' }
    await assert.rejects(sendWarmUp(core, state, { ...hop, headers: H({}) }), /the target is down/)
    releaseRoundQuiesce(core, state.session)
    assert.deepEqual(leases, [lease])
  })
})
