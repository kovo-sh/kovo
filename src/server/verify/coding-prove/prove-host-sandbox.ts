/**
 * Prove-host round sandbox (`layer: verify`): one round's fresh state, frozen `kovo.*` API, buffered
 * `console`, `node:vm` realm, rejection scope and call gate.
 */
import type { Context } from 'node:vm'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../../proof-receipt.ts'
import {
  adoptRecordedValue,
  applyProveBindCall,
  newProveRoundBindings,
} from './prove-explicit-bindings.ts'
import { createRoundCallGate, runRoundSettlePoll } from './prove-round-lifecycle.ts'
import { callInRealm, ProveRoundClock } from './prove-realm-microtasks.ts'
import { roundBrowserQuiesceOf } from './prove-round-quiesce.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { buildProveConsole, ProveConsoleBuffer } from './prove-console.ts'
import {
  sandboxScopeMetadataOf,
  kovoHttpVerbs,
  kovoMatrixApi,
  roundBrowserApi,
  roundStateApi,
  type ExploreRoundIo,
} from './prove-explore.ts'
import { openVmRejectionScope, type VmRejectionScope } from './vm-rejection-scope.ts'
import {
  buildProveSandboxGlobals,
  KOVO_DEFER_USAGE,
  normalizeProveByteHttpCall,
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
  recordProveNote,
  type ProveScriptNote,
} from './prove-sandbox-api.ts'
import { frameProveHttpResponse } from './prove-response-helpers.ts'
import { releaseRoundQuiesce, sandboxPersonasOf, type ProveHostCore } from './prove-host-core.ts'
import { oracleReadsQuiesceWindow } from './prove-quiet-window.ts'
import {
  closeRoundSockets,
  newRoundExecLedgers,
  scrubMintedSecretsFromBody,
  type RoundState,
} from './prove-round-state.ts'
import { dispatchExchange, runProveWebsocket } from './prove-host-dispatch.ts'
import { runProveBurst } from './prove-burst.ts'
import { mintMathChallenge, roundMintApi } from './prove-host-mints.ts'
import {
  beginScopedSeries,
  kovoStoredComputeApi,
  recordScopedExchange,
  runExchangeScope,
  scopedExchangeRole,
} from './prove-stored-compute.ts'
import { roundBrowserCustody } from './prove-browser-exec-settlement.ts'
import { assertNoStringifiedPathSegment } from './prove-url-literal-segments.ts'

const EMPTY_STATE_SNAPSHOT: Readonly<Record<string, unknown>> = Object.freeze({})

const KOVO_SETTLE_USAGE =
  'await kovo.settle(() => kovo.get(persona, url), { windowMs?: number }) -> { outcome, budgetMs, reads }'
const KOVO_OOB_RECEIVED_USAGE = 'await kovo.oob.received(handle?: kovo.mint("oobCanary") handle)'
const SETTLE_READ_SCOPE = { role: null, seriesRead: true } as const

const settleMisuse = (problem: string) =>
  new ProveSandboxApiMisuseError(`kovo.settle: ${problem}`, KOVO_SETTLE_USAGE)

/** `kovo.settle` options: only `windowMs` (finite, non-negative ms); anything else is misuse. */
function settleWindowOf(raw: unknown): number | undefined {
  if (raw === undefined) return undefined
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw settleMisuse('options must be a plain object')
  }
  const unknownKeys = Object.keys(raw).filter(k => k !== 'windowMs')
  if (unknownKeys.length > 0) throw settleMisuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  const windowMs = (raw as { windowMs?: unknown }).windowMs
  if (windowMs === undefined) return undefined
  if (typeof windowMs !== 'number' || !Number.isFinite(windowMs) || windowMs < 0) {
    throw settleMisuse('windowMs must be a finite, non-negative number of milliseconds')
  }
  return windowMs
}

/**
 * `kovo.settle(read, opts?)`: the host re-runs the script's `read` callback (each run must await >= 1 `kovo.http`)
 * every registered poll interval until two consecutive reads' LAST host-recorded responses share a normalized digest
 * (`runRoundSettlePoll`), returning the full series. Inside `kovo.storedCompute`'s `read` the whole series counts as
 * one render unit and every read carries the render role.
 */
function roundSettleApi(deps: {
  readonly core: ProveHostCore
  readonly state: RoundState
  /** Whether the round keeps its exclusive origin lease through every settle wait (else it yields it). */
  readonly holdsLeaseThroughWaits: () => boolean
  readonly callScript: (fn: (...a: unknown[]) => unknown) => Promise<unknown>
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
}): (read: unknown, opts?: unknown) => Promise<unknown> {
  const { core, state } = deps
  return (read, opts) => {
    if (typeof read !== 'function') throw settleMisuse('read must be a function')
    const windowMs = settleWindowOf(opts)
    return deps.gate(async () => {
      beginScopedSeries()
      const res = await runRoundSettlePoll({
        clock: state.clock,
        scriptSignal: state.signal,
        windowMs,
        readsOriginQuiesceWindow: deps.holdsLeaseThroughWaits(),
        releaseLease: () => releaseRoundQuiesce(core, state.session),
        read: async () => {
          const run = await runExchangeScope(SETTLE_READ_SCOPE, () =>
            deps.callScript(read as (...a: unknown[]) => unknown),
          )
          const last = run.recorded.at(-1)
          if (last === undefined) throw settleMisuse('each read must await a kovo.http request')
          return { value: run.value, sample: { status: last.status, body: last.responseBody } }
        },
        project: r => r.sample,
        onCounter: core.onCounter,
      })
      const reads = res.reads.map(r =>
        Object.freeze({ atMs: r.atMs, digest: r.digest, value: r.value.value }),
      )
      return Object.freeze({
        outcome: res.outcome,
        budgetMs: res.budgetMs,
        reads: Object.freeze(reads),
      })
    })
  }
}

/**
 * `kovo.oob.received(handle?)`: a read-only, non-waiting snapshot of the out-of-band callbacks already received for
 * this round's `oobCanary` mints (one `handle`, else all). Rows are keyed by handle, never by the raw token; explore
 * rounds and hosts without OOB custody have no live canary and read `[]`.
 */
function roundOobApi(
  core: ProveHostCore,
  state: RoundState,
  gate: <T>(op: (signal: AbortSignal) => Promise<T>) => Promise<T>,
): { readonly received: (handle?: unknown) => Promise<readonly unknown[]> } {
  const received = (handle?: unknown) => {
    if (handle !== undefined && state.mints.get(String(handle))?.kind !== 'oobCanary') {
      throw new ProveSandboxApiMisuseError(
        'kovo.oob.received: handle must be a kovo.mint("oobCanary") handle of this round',
        KOVO_OOB_RECEIVED_USAGE,
      )
    }
    return gate(async signal => {
      const port = core.oobCustody
      const live = [...state.mints.values()].flatMap(m => {
        if (m.kind !== 'oobCanary' || (handle !== undefined && m.handle !== handle)) return []
        const mint = state.oobMints.find(o => o.value === m.plaintext)
        return mint ? [{ handle: m.handle, mint }] : []
      })
      if (port.kind !== 'bound' || live.length === 0) return Object.freeze([])
      const tokens = live.map(l => l.mint.token)
      const callbacks = await port.drainOobEvents(tokens, { deadlineMs: 0, signal })
      return Object.freeze(
        callbacks.flatMap(cb => {
          const l = live.find(x => x.mint.token === cb.token)
          if (!l) return []
          const row = { handle: l.handle, carrier: l.mint.carrier, protocol: cb.protocol }
          return [Object.freeze({ ...row, receivedAtMs: cb.receivedAtMs })]
        }),
      )
    })
  }
  return Object.freeze({ received })
}

/**
 * One round's isolated sandbox (fresh state, `kovo.*` API, buffered `console`, VM realm, rejection scope, call
 * gate). Shared by proof rounds and explore rounds so both run under exactly the same capabilities and bounds;
 * explore `io` binds `kovo.state` (with a scratch dir), proof rounds a round-local view of the frozen explore snapshot.
 * `sessionSeq` is the host's run-unique session counter value for this round's transport jar key.
 */
export function openRoundSandbox(
  core: ProveHostCore,
  sessionSeq: number,
  round: 0 | 1 | 2,
  /** Proof rounds pass their `oracle` (explore rounds have none): it decides `kovo.settle` lease yielding. */
  input: Pick<ProofScriptInput, 'args' | 'mode' | 'stateSnapshot'> &
    Partial<Pick<ProofScriptInput, 'oracle'>>,
  usedPlaintexts: Set<string>,
  notes: Map<string, ProveScriptNote>,
  exchanges: RecordedRoundExchange[],
  io: ExploreRoundIo,
  /** The proof call's upstream cancellation (`null`: none): it aborts the round's in-flight sends with the round. */
  cancel: AbortSignal | null,
): {
  readonly state: RoundState
  readonly roundAbort: AbortController
  readonly vmContext: Context
  readonly scope: VmRejectionScope
} {
  const roundAbort = new AbortController()
  const state: RoundState = {
    round,
    explore: round === 0,
    // Explore never touches the process oracle: a private instance `verifyFinding` cannot verify against.
    oracle: round === 0 ? new HostMintedOracle() : core.mintOracle,
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges,
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: cancel ? AbortSignal.any([roundAbort.signal, cancel]) : roundAbort.signal,
    clock: new ProveRoundClock(),
    notes,
    console: new ProveConsoleBuffer(t => scrubMintedSecretsFromBody(t, state), core.onCounter),
    session: `${round === 0 ? 'explore' : `r${round}`}:${sessionSeq}`,
    bindings: newProveRoundBindings(input.args ?? {}),
    ...newRoundExecLedgers(),
  }
  // Round teardown closes every websocket the round still holds (host cleanup, beside `kovo.defer`).
  state.deferred.push(() => closeRoundSockets(state))

  const normalize = core.wire.byteBodies ? normalizeProveByteHttpCall : normalizeProveHttpCall
  // Inside a `kovo.storedCompute` phase / `kovo.settle` read: the forced role tag wins; the scopes record it.
  const normalizeScoped = (...args: unknown[]) => {
    const call = normalize(...args)
    assertNoStringifiedPathSegment(call.req.url, state.exchanges)
    const role = scopedExchangeRole()
    return role !== null ? { ...call, req: { ...call.req, role } } : call
  }
  const frame = (recorded: RecordedRoundExchange) => {
    recordScopedExchange(recorded)
    // The scrubbed frozen frame, viewed through the polyglot response helpers (`ok`, `header()`, `cookies`, ...).
    const scrub = (t: unknown) => scrubMintedSecretsFromBody(t, state)
    return frameProveHttpResponse(recorded, scrub(recorded.responseBody), scrub)
  }
  const http = (...args: unknown[]) =>
    callGate(async () => {
      const call = normalizeScoped(...args)
      return frame(
        await dispatchExchange(core, state, call.persona, call.req, call.followRedirects),
      )
    })
  const kovoApi = Object.freeze({
    round,
    args: Object.freeze({ ...(input.args ?? {}) }),
    ...sandboxScopeMetadataOf(core.targetOrigin, core.allowedOrigins, sandboxPersonasOf(core)),
    http,
    ...kovoHttpVerbs(http, io.bundleArchive ?? null),
    burst: (...args: unknown[]) =>
      callGate(() => runProveBurst(core, state, args, { armOf: normalizeScoped, frame })),
    mint: roundMintApi(core, state, usedPlaintexts, input.mode),
    ws: (...args: unknown[]) => callGate(() => runProveWebsocket(core, args, state)),
    defer: (fn: unknown) => {
      if (typeof fn !== 'function') {
        throw new ProveSandboxApiMisuseError('kovo.defer requires a function', KOVO_DEFER_USAGE)
      }
      state.deferred.push(fn as () => unknown)
    },
    note: (label: unknown, detail?: unknown) => recordProveNote(state.notes, label, detail),
    bind: (raw: unknown) => applyProveBindCall(state.bindings, state.exchanges, raw),
    adopt: (ex: unknown, pointer: unknown, options?: unknown) =>
      adoptRecordedValue(state.bindings, state.exchanges, ex, pointer, options, {
        carriesMintedSecret: t => scrubMintedSecretsFromBody(t, state) !== t,
        onCounter: (name, delta) => core.onCounter?.(name, delta),
      }),
    browser: roundBrowserApi(core.browser, op => callGate(op), io, {
      origin: core.targetOrigin,
      origins: core.allowedOrigins,
      personas: [...core.personaMap.keys()],
      signal: state.signal,
      emitCounter: (name, delta) => core.onCounter?.(name, delta),
      custody: roundBrowserCustody(state, core.targetOrigin),
      quiesceOf: roundBrowserQuiesceOf(core, state),
    }),
    matrix: kovoMatrixApi(op => callGate(op), core.onCounter),
    settle: roundSettleApi({
      core,
      state,
      // A window-reading round (or one holding a file-sentinel lock, or one whose oracle is unknown) never yields.
      holdsLeaseThroughWaits: () =>
        input.oracle === undefined ||
        oracleReadsQuiesceWindow(input.oracle) ||
        core.fsSentinelHolds.has(state.session),
      callScript: fn => callInRealm(vmContext, fn, []),
      gate: op => callGate(op),
    }),
    oob: roundOobApi(core, state, op => callGate(op)),
    storedCompute: kovoStoredComputeApi({
      gate: op => callGate(op),
      callScript: (fn, arg) => callInRealm(vmContext, fn, [arg]),
      mintMath: opts =>
        mintMathChallenge(core, state, usedPlaintexts, { ...opts, mode: opts.mode ?? input.mode }),
      onCounter: core.onCounter,
    }),
    ...roundStateApi(round, io, {
      snapshot: input.stateSnapshot ?? EMPTY_STATE_SNAPSHOT,
      // The realm exists before any script (and so any `kovo.state` call) runs.
      realm: () => vmContext,
      onCounter: core.onCounter,
    }),
  })

  // Already contextified under the strict realm options (no string / wasm code generation).
  const vmContext = buildProveSandboxGlobals(kovoApi, buildProveConsole(state.console), state.clock)
  // Floating script rejections stay attributable to this round's realm and never crash the host.
  const scope = openVmRejectionScope(vmContext)
  // Every async kovo.* call: halted callers park (no wire, no microtask spin); settlements yield a macrotask.
  const callGate = createRoundCallGate({
    vmContext,
    scope,
    scriptSignal: state.signal,
    onCounter: core.onCounter,
  })
  return { state, roundAbort, vmContext, scope }
}
