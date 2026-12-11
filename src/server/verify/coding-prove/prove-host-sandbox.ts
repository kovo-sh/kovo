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
import { createRoundCallGate } from './prove-round-lifecycle.ts'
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
import { sandboxPersonasOf, type ProveHostCore } from './prove-host-core.ts'
import {
  closeRoundSockets,
  newRoundExecLedgers,
  scrubMintedSecretsFromBody,
  type RoundState,
} from './prove-round-state.ts'
import { dispatchExchange, runProveWebsocket } from './prove-host-dispatch.ts'
import { mintMathChallenge, roundMintApi } from './prove-host-mints.ts'
import { activeStoredComputePhase, kovoStoredComputeApi } from './prove-stored-compute.ts'
import { roundBrowserCustody } from './prove-browser-exec-settlement.ts'
import { assertNoStringifiedPathSegment } from './prove-url-literal-segments.ts'

const EMPTY_STATE_SNAPSHOT: Readonly<Record<string, unknown>> = Object.freeze({})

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
  input: Pick<ProofScriptInput, 'args' | 'mode' | 'stateSnapshot'>,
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
  const http = (...args: unknown[]) =>
    callGate(async () => {
      const call = normalize(...args)
      assertNoStringifiedPathSegment(call.req.url, state.exchanges)
      // Inside a `kovo.storedCompute` phase: the phase's role tag wins and the exchange is recorded on the phase.
      const phase = activeStoredComputePhase()
      const req = phase?.role ? { ...call.req, role: phase.role } : call.req
      const recorded = await dispatchExchange(core, state, call.persona, req, call.followRedirects)
      phase?.recorded.push(recorded)
      // The scrubbed frozen frame, viewed through the polyglot response helpers (`ok`, `header()`, `cookies`, ...).
      const scrub = (t: unknown) => scrubMintedSecretsFromBody(t, state)
      return frameProveHttpResponse(recorded, scrub(recorded.responseBody), scrub)
    })
  const kovoApi = Object.freeze({
    round,
    args: Object.freeze({ ...(input.args ?? {}) }),
    ...sandboxScopeMetadataOf(core.targetOrigin, core.allowedOrigins, sandboxPersonasOf(core)),
    http,
    ...kovoHttpVerbs(http, io.bundleArchive ?? null),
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
