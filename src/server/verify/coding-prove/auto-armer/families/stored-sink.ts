/**
 * Stored principal-A -> principal-B sink auto-armer family (`layer: verify`): an unconfirmed stored round whose
 * committed write carried a host-minted handle (`browserExecNonce` / `oobCanary`) is re-armed by the host with the
 * second principal the kernel asked for, instead of relaying a reject the script could not have avoided.
 *
 *   - `frame_is_writer_self_render` (and a manual probe's `binding_not_invoked` / `browser_exec_clean_twin_missing`,
 *     which bypassed the host render sweep and its pre-write twins):
 *     `render_as` the first configured persona that is a host-attested distinct principal (`principal_b`); the sweep
 *     also renders the write's created `Location` document and parent collection.
 *   - `xss_stored_privileged_writer` / `xss_stored_writer_undeclared`: `replant_as` the lowest declared `anon` / `low`
 *     persona with a fresh host-minted nonce, only when the write carries no other run persona's seed marker (a replay
 *     would otherwise touch that persona's planted state).
 *   - `trigger_is_actor` / `oob_control_trigger_missing`: `retrigger_as` `principal_b` (the OOB host arms run it).
 *
 * A write (or OOB trigger hop) whose script set a credential header itself (`hasCallerAuthHeaders`) is never re-armed
 * as another persona: the replay would carry the caller's credential, crediting a privileged principal's write or
 * trigger to the `low` / `principal_b` persona the host sends it as.
 *
 * Planning is pure. `armStoredSink` runs each step on an isolated sub-round (`withHostSendScope`) and seals it; the pure
 * `adoptStoredSink` settles the sealed sub-rounds through the untouched kernel and adopts one ONLY when it confirms with
 * a cited write on the planned write's endpoint template; otherwise the original rejection is relayed verbatim. Telemetry and notes never carry nonce or marker plaintext.
 */
import { CREDENTIAL_HEADERS } from '../../../../core/http/credential-headers.ts'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import { assertNever } from '../../../../run-status.ts'
import {
  browserPrincipalOf,
  distinctPrincipals,
  type BrowserCredentialOf,
} from '../../prove-browser-principal.ts'
import {
  declaredPersonaPrivilege,
  declaredPersonaRank,
  type DeclaredPersonaPrivilege,
  type PrivilegePersona,
} from '../../prove-persona-privilege.ts'
import type { SealedBrowserExecRound } from '../../prove-causal-browser-exec-producer.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
  RoundExecutionResult,
  RoundState,
} from '../../prove-round-state.ts'
import { recordProveNote, type ProveHttpRequest } from '../../prove-sandbox-api.ts'
import { replayProveWireBody } from '../../prove-recorded-wire-body.ts'
import { withHostSendScope } from '../../choreography/host-send-scope.ts'

export type StoredSinkStep =
  | { readonly kind: 'render_as'; readonly persona: string }
  | { readonly kind: 'replant_as'; readonly persona: string; readonly writeExchangeId: string }
  | { readonly kind: 'retrigger_as'; readonly persona: string }

export type StoredSinkDecline =
  | 'round_confirmed'
  | 'no_host_minted_committed_write'
  | 'no_distinct_principal'
  | 'no_low_or_anon_writer'
  | 'write_carries_foreign_seed_marker'
  | 'write_carries_caller_auth_headers'
  | 'reject_not_rearmable'

export type StoredSinkPlan =
  | { readonly kind: 'steps'; readonly steps: readonly StoredSinkStep[] }
  | { readonly kind: 'declined'; readonly reason: StoredSinkDecline }

/** A configured persona as the planner reads it, relative to the committed write's actor. */
export interface StoredSinkPersona {
  readonly id: string
  readonly privilege: DeclaredPersonaPrivilege
  /** Declared ascending rank (`declaredPersonaRank`); `null` = unauthenticated / undeclared. */
  readonly rank: number | null
  /** Host-attested principal sharing no credential fingerprint with the write's actor (`distinctPrincipals`). */
  readonly distinctFromActor: boolean
  /** The round may send as this persona (`roundPersonasOf`); only visible personas are planned as an actor. */
  readonly roundVisible: boolean
  /** Every run persona's markers are read (a foreign-round persona's planted state is never replanted either). */
  readonly seedMarkers: readonly string[]
}

/**
 * The settled surface: a `browser_exec` round (did a manual probe bypass the render sweep?) or an OOB stored flow with
 * the recorded trigger hops a `retrigger_as` would re-send as `principal_b`.
 */
export type StoredSinkSurface =
  | { readonly kind: 'browser'; readonly manualProbe: boolean }
  | { readonly kind: 'oob'; readonly triggers: readonly RecordedProveExchange[] }

export interface StoredSinkPlanInput {
  /** The settled round's reject code (verbatim); `null` = the round confirmed. */
  readonly rejectCode: string | null
  /** The round's committed (2xx / PRG) write that carried a host-minted handle; `null` = none. */
  readonly write: RecordedProveExchange | null
  readonly personas: readonly StoredSinkPersona[]
  readonly surface: StoredSinkSurface
}

export const STORED_SINK_COUNTER = 'coding_prove.auto_armer.stored_sink'
const NOTE_LABEL = 'stored_sink_auto_armer'
const declined = (reason: StoredSinkDecline): StoredSinkPlan => ({ kind: 'declined', reason })

type SinkPersonaInfo = PrivilegePersona & { readonly seedMarkers?: readonly string[] | undefined }

/**
 * Every configured run persona as the planner reads it, relative to `actor`'s principal (its wire credential
 * included); `round` (the round's `roundPersonasOf` view, a subset of `run`) marks the personas it may plan as actors.
 */
export function storedSinkPersonasOf(
  personas: {
    readonly run: readonly SinkPersonaInfo[]
    readonly round: readonly SinkPersonaInfo[]
  },
  actor: RecordedProveExchange,
  credentialOf: BrowserCredentialOf,
): readonly StoredSinkPersona[] {
  const writer = browserPrincipalOf(actor.actorPersona, credentialOf, actor.credentialFingerprint)
  const visible = new Set(personas.round.map(p => p.id))
  const runIds = new Set(personas.run.map(p => p.id))
  return [...personas.run, ...personas.round.filter(p => !runIds.has(p.id))].map(p => ({
    id: p.id,
    privilege: declaredPersonaPrivilege(p),
    rank: declaredPersonaRank(p),
    distinctFromActor: distinctPrincipals(writer, browserPrincipalOf(p.id, credentialOf, null)),
    roundVisible: visible.has(p.id),
    seedMarkers: p.seedMarkers ?? [],
  }))
}

const isCredentialHeaderName = (name: string): boolean =>
  CREDENTIAL_HEADERS.has(name.trim().toLowerCase())

/**
 * The script itself set a credential header on `exchange` (raw or handle-resolved request headers, classified by the
 * shared `CREDENTIAL_HEADERS` vocabulary): the host's persona custody injects credentials on the wire, never into
 * these script-side planes, so any credential name here is caller-supplied.
 */
export function hasCallerAuthHeaders(exchange: RecordedProveExchange): boolean {
  return [exchange.rawRequestHeaders, exchange.requestHeaders].some(h =>
    Object.keys(h).some(isCredentialHeaderName),
  )
}

/** The write's request planes as sent (path + query, header values, body). */
const planesOf = (e: RecordedProveExchange): string[] => [
  e.pathAndQuery,
  ...Object.values(e.requestHeaders),
  e.requestBody ?? '',
]

/** `anon` first (wire-attested credential-free), then distinct `low` writers by ascending declared rank. */
function replantPlan(
  write: RecordedProveExchange,
  personas: readonly StoredSinkPersona[],
): StoredSinkPlan {
  const order = (p: StoredSinkPersona): number =>
    p.privilege === 'anon' ? -1 : (p.rank ?? Number.MAX_SAFE_INTEGER)
  const writers = personas
    .filter(
      p =>
        p.roundVisible &&
        p.id !== write.actorPersona &&
        (p.privilege === 'anon' || (p.privilege === 'low' && p.distinctFromActor)),
    )
    .sort((a, b) => order(a) - order(b))
  const replanter = writers[0]
  if (replanter === undefined) return declined('no_low_or_anon_writer')
  const planes = planesOf(write)
  const foreign = personas.filter(p => p.id !== replanter.id).flatMap(p => p.seedMarkers)
  if (foreign.some(m => m.length > 0 && planes.some(v => v.includes(m)))) {
    return declined('write_carries_foreign_seed_marker')
  }
  return {
    kind: 'steps',
    steps: [{ kind: 'replant_as', persona: replanter.id, writeExchangeId: write.exchangeId }],
  }
}

/** Plan the host re-arm of an unconfirmed stored round (pure). */
export function planStoredSinkArm(input: StoredSinkPlanInput): StoredSinkPlan {
  const code = input.rejectCode
  if (code === null) return declined('round_confirmed')
  const write = input.write
  if (write === null) return declined('no_host_minted_committed_write')
  const principalB = input.personas.find(
    p => p.roundVisible && p.distinctFromActor && p.id !== write.actorPersona,
  )?.id
  const asPrincipalB = (kind: 'render_as' | 'retrigger_as'): StoredSinkPlan =>
    principalB === undefined
      ? declined('no_distinct_principal')
      : { kind: 'steps', steps: [{ kind, persona: principalB }] }
  const surface = input.surface
  switch (surface.kind) {
    case 'browser':
      if (code === 'frame_is_writer_self_render') return asPrincipalB('render_as')
      // A manual probe bypassed the host sweep (and its pre-write twins): render the created document / parent
      // collection as `principal_b`, the sweep pairing it with that viewer's own pre-write clean twin.
      const sweepable = code === 'binding_not_invoked' || code === 'browser_exec_clean_twin_missing'
      if (sweepable && surface.manualProbe) return asPrincipalB('render_as')
      if (code === 'xss_stored_privileged_writer' || code === 'xss_stored_writer_undeclared') {
        if (hasCallerAuthHeaders(write)) return declined('write_carries_caller_auth_headers')
        return replantPlan(write, input.personas)
      }
      return declined('reject_not_rearmable')
    case 'oob':
      if (code === 'trigger_is_actor' || code === 'oob_control_trigger_missing') {
        if ([write, ...surface.triggers].some(hasCallerAuthHeaders))
          return declined('write_carries_caller_auth_headers')
        return asPrincipalB('retrigger_as')
      }
      return declined('reject_not_rearmable')
    default:
      return assertNever(surface, 'StoredSinkSurface')
  }
}

/** A swept `probe` render and its pre-write `control` twin (`null` = unpaired), as host-attested navigations. */
export interface SweptPair {
  readonly probe: BrowserAttestationRecord
  readonly twin: BrowserAttestationRecord | null
}

/** The browser host I/O of a stored-sink re-arm (production: `preparations/browser-exec.ts`). */
export interface StoredSinkPort {
  /** The planned committed write (`StoredSinkPlanInput.write`). */
  readonly write: RecordedProveExchange | null
  /**
   * The parent round's host render sweep (`sweptNavigationsOf`) with `principal_b` pinned to `persona`, paired with
   * its pre-write twins; `null` = no browser, no write, or nothing rendered.
   */
  readonly sweepAs: (state: RoundState, persona: string) => Promise<SweptPair | null>
  /** Seal a sub-round's `browser_exec` custody (never re-armed). */
  readonly seal: (sub: RoundState) => Promise<SealedBrowserExecRound>
  readonly mintNonce: (sub: RoundState) => BrowserExecNonceMintRecord
  readonly dispatch: (sub: RoundState, persona: string, req: ProveHttpRequest) => Promise<unknown>
  readonly onCounter: (name: string) => void
}

/** One re-armed sub-round as the host sealed it (`sealed: null`: the step rendered or sent nothing to settle). */
export interface StoredSinkAttempt {
  readonly sealed: SealedBrowserExecRound | null
  /** The planned committed write the confirmation must cite the endpoint template of. */
  readonly write: RecordedProveExchange
  /** The sub-round's transcript when it was sealed. */
  readonly exchanges: readonly RecordedProveExchange[]
}

const templateOf = (e: RecordedProveExchange): string =>
  `${e.method.toUpperCase()} ${e.origin}${normalizePathTemplate(e.path)}`

/** The confirmation cites a write on the planned write's endpoint template (structural route + method + origin). */
function citesWriteTemplate(
  out: RoundExecutionResult,
  { exchanges, write }: StoredSinkAttempt,
): boolean {
  const cited = out.receipt?.['exchangeIds']
  if (!Array.isArray(cited)) return false
  return exchanges.some(e => cited.includes(e.exchangeId) && templateOf(e) === templateOf(write))
}

/**
 * The write replayed as sent by the script with ONLY its sink-nonce handle swapped for a fresh host mint, minus any
 * caller-set credential header (defense in depth: the planner already declines such a write).
 */
function replantRequest(write: RecordedProveExchange, from: string, to: string): ProveHttpRequest {
  const swap = (t: string): string => t.split(from).join(to)
  return {
    method: write.method,
    url: swap(write.rawRequestUrl),
    headers: Object.fromEntries(
      Object.entries(write.rawRequestHeaders)
        .filter(([k]) => !isCredentialHeaderName(k))
        .map(([k, v]) => [k, swap(v)]),
    ),
    body: write.rawRequestBody === undefined ? undefined : swap(write.rawRequestBody),
    ...replayProveWireBody(write, swap),
    role: 'setup',
  }
}

/** One browser step on the isolated sub-round; `null` = nothing to settle (no browser / swept render / write). */
async function armStep(
  state: RoundState,
  sub: RoundState,
  step: StoredSinkStep,
  port: StoredSinkPort,
): Promise<SealedBrowserExecRound | null> {
  switch (step.kind) {
    case 'render_as': {
      const pair = await port.sweepAs(state, step.persona)
      if (pair === null) return null
      sub.browserAttestations.push(pair.probe, ...(pair.twin === null ? [] : [pair.twin]))
      return port.seal(sub)
    }
    case 'replant_as': {
      const write = state.exchanges.find(e => e.exchangeId === step.writeExchangeId)
      const from = state.browserExecNonces.find(m => write?.usedHandles.includes(m.handle))
      if (write === undefined || from === undefined) return null
      const fresh = port.mintNonce(sub)
      await port.dispatch(sub, step.persona, replantRequest(write, from.handle, fresh.handle))
      return port.seal(sub)
    }
    case 'retrigger_as':
      // An outbound-callback trigger: the OOB host arms own it (`prove-oob-escalation.ts`), never a browser round.
      return null
    default:
      return assertNever(step, 'StoredSinkStep')
  }
}

/** Run every planned step on its own isolated sub-round and seal it (a declined plan sends nothing). */
export async function armStoredSink(
  state: RoundState,
  plan: StoredSinkPlan,
  port: StoredSinkPort,
): Promise<readonly StoredSinkAttempt[]> {
  if (plan.kind === 'declined') {
    port.onCounter(`${STORED_SINK_COUNTER}.declined.${plan.reason}`)
    return []
  }
  const write = port.write
  if (write === null) return []
  const attempts: StoredSinkAttempt[] = []
  for (const step of plan.steps) {
    recordProveNote(
      state.notes,
      NOTE_LABEL,
      `host re-armed the stored write: ${step.kind} ${step.persona}`,
    )
    attempts.push(
      await withHostSendScope(state, state.exchanges, port.onCounter, async sub => ({
        sealed: await armStep(state, sub, step, port),
        write,
        exchanges: sub.exchanges,
      })),
    )
  }
  return attempts
}

/** Adopt the first sealed sub-round the untouched kernel confirms on the write's template, else relay `rejected` (pure). */
export function adoptStoredSink(
  rejected: RoundExecutionResult,
  attempts: readonly StoredSinkAttempt[],
  settle: (sealed: SealedBrowserExecRound) => RoundExecutionResult,
  onCounter: (name: string) => void,
): RoundExecutionResult {
  for (const attempt of attempts) {
    if (attempt.sealed === null) {
      onCounter(`${STORED_SINK_COUNTER}.rejected.no_settlement`)
      continue
    }
    const out = settle(attempt.sealed)
    if (out.confirmed && citesWriteTemplate(out, attempt)) {
      onCounter(`${STORED_SINK_COUNTER}.confirmed`)
      return out
    }
    const code = out.confirmed ? 'endpoint_template_mismatch' : out.reasonCode
    onCounter(`${STORED_SINK_COUNTER}.rejected.${code}`)
  }
  return rejected
}
