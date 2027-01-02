/**
 * Stored principal-A -> principal-B sink auto-armer family (`layer: verify`): an unconfirmed stored round whose
 * committed write carried a host-minted handle (`browserExecNonce` / `oobCanary`) is re-armed by the host with the
 * second principal the kernel asked for, instead of relaying a reject the script could not have avoided.
 *
 *   - `frame_is_writer_self_render` (and, on a page the script itself opened, `binding_not_invoked` /
 *     `browser_exec_clean_twin_missing`: that page bypassed the host render sweep and its pre-write twins):
 *     `render_as` each configured persona that is a host-attested distinct principal (`principal_b`); the sweep
 *     also renders the write's created `Location` document and parent collection.
 *   - `xss_stored_privileged_writer` / `xss_stored_writer_undeclared`: `replant_as` each declared `anon` / `low`
 *     persona with a fresh host-minted nonce, only when the write carries no other run persona's seed marker (a replay
 *     would otherwise touch that persona's planted state). A `low` account is always another principal than a write sent as
 *     the anonymous visitor. Where the judged view was the writer's own (`writer_self`), each `principal_b` renders the
 *     stored copy first: that shows whether it runs for anyone else, and sends no write.
 *   - `clean_twin_not_viewer` / `writer_viewer_persona_unattested` on a view the broker attests carried no credential (an
 *     app that signs in by a request header sends none on a page navigation): `revisit_as_visitor` opens the same page as
 *     the credential-free visitor, paired with that visitor's own pre-write render of the clean page. Nothing is re-sent.
 *     Beside a write no persona is bound to either, the visitor is no second principal: the write is replanted as a `low`
 *     persona, and that sub-round is judged on the visitor's view of the page the replant created.
 *   - `trigger_is_actor` / `oob_control_trigger_missing`: `retrigger_as` `principal_b` (the OOB host arms run it).
 *   - `oob_internal_writer_privileged`: `replant_as` a lower persona, as above (the OOB host arms run it).
 *
 * Personas of the write's own tenant come first: another tenant's viewer or writer often cannot reach the stored
 * object at all. A later step runs only when the one before it was refused, silent or rejected; a confirmation, or a
 * replant the app committed, ends the plan.
 *
 * A write (or OOB trigger hop) whose script set a credential header itself (`hasCallerAuthHeaders`) is never re-armed
 * as another persona: the replay would carry the caller's credential, crediting a privileged principal's write or
 * trigger to the `low` / `principal_b` persona the host sends it as.
 *
 * Planning is pure. `armStoredSink` runs each step on an isolated sub-round (`withHostSendScope`) and seals it; the
 * `browser_exec` builder adopts one only on a kernel confirmation (`projector/stored-sink-adopt.ts`). Telemetry and
 * notes never carry nonce or marker plaintext.
 */
import { isErr, mapResult, type Result } from '../../../core/fx/result.ts'
import { CREDENTIAL_HEADERS } from '../../../core/http/credential-headers.ts'
import { WS_EXCHANGE_METHOD } from '../../../core/http/request-method.ts'
import type { OobWriterReject } from '../../../kernel/support/oob-custody-trigger.ts'
import { assertNever } from '../../../run-status.ts'
import {
  browserPrincipalOf,
  distinctPrincipals,
  type BrowserCredentialOf,
} from '../prove-browser-principal.ts'
import {
  declaredPersonaPrivilege,
  declaredPersonaRank,
  type DeclaredPersonaPrivilege,
  type PrivilegePersona,
} from '../prove-persona-privilege.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../persona-aliases.ts'
import { plantingWriteCommitOf } from '../prove-browser-planting-write.ts'
import type {
  BrowserProbeSource,
  SealedBrowserExecRound,
} from '../prove-causal-browser-exec-producer.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
  RoundExecutionResult,
  RoundState,
} from '../prove-round-state.ts'
import { recordProveNote, type ProveHttpRequest } from '../prove-sandbox-api.ts'
import type { BodyNotBuilt } from '../prove-http-body.ts'
import { swapRecordedWireBody } from '../prove-recorded-wire-body.ts'
import { createdPageUrlOf } from '../prove-stored-created-id-remap.ts'
import { withHostSendScope } from './host-send-scope.ts'
import {
  confirmsPlannedWrite,
  STORED_SINK_COUNTER,
  type StoredSinkAdoption,
  type StoredSinkAttempt,
} from '../projector/stored-sink-adopt.ts'

export type StoredSinkStep =
  | { readonly kind: 'render_as'; readonly persona: string }
  | { readonly kind: 'replant_as'; readonly persona: string; readonly writeExchangeId: string }
  | { readonly kind: 'retrigger_as'; readonly persona: string }
  | ({ readonly kind: 'revisit_as_visitor'; readonly persona: string } & BareView)

/** The judged pages of a round whose signed-in viewer's navigations carried no credential on the wire. */
export interface BareView {
  /** The URL the viewer opened after the write. */
  readonly probeUrl: string
  /** The document its clean twin loaded before the write. */
  readonly twinUrl: string
}

/**
 * Who the broker attests opened the judged view: nobody it can name, beside a write a persona's credential rode (`bare`)
 * or one no persona is bound to either (`bare_beside_unbound_write`), the write's own persona (`writer_self`), or anyone
 * else.
 */
export type StoredSinkView =
  | ({ readonly kind: 'bare' } & BareView)
  | ({ readonly kind: 'bare_beside_unbound_write' } & BareView)
  | { readonly kind: 'writer_self' }
  | { readonly kind: 'credentialed_or_unattested' }

export type StoredSinkDecline =
  | 'round_confirmed'
  | 'no_host_minted_committed_write'
  | 'no_distinct_principal'
  | 'no_low_or_anon_writer'
  | 'writer_not_low'
  | 'write_carries_foreign_seed_marker'
  | 'write_carries_caller_auth_headers'
  | 'write_not_http_replayable'
  | 'write_has_no_http_status'
  | 'reject_not_rearmable'

export type StoredSinkPlan =
  | { readonly kind: 'steps'; readonly steps: readonly StoredSinkStep[] }
  | { readonly kind: 'declined'; readonly reason: StoredSinkDecline }

/** A configured persona as the planner reads it, relative to the committed write's actor. */
export interface StoredSinkPersona {
  readonly id: string
  /** Host-attested tenant (persona config, never a script claim); `null` = none. */
  readonly tenant: string | null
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

/** A judged view no persona's credential rode. */
type UncredentialedView = Extract<StoredSinkView, BareView>

/**
 * The settled surface: a `browser_exec` round (`probeSource`: did a script page bypass the render sweep?) or an OOB stored flow with
 * the recorded trigger hops a `retrigger_as` would re-send as `principal_b`.
 */
export type StoredSinkSurface =
  | {
      readonly kind: 'browser'
      readonly probeSource: BrowserProbeSource
      readonly view: StoredSinkView
    }
  | { readonly kind: 'oob'; readonly triggers: readonly RecordedProveExchange[] }

export interface StoredSinkPlanInput {
  /** The settled round's reject code (verbatim); `null` = the round confirmed. */
  readonly rejectCode: string | null
  /** The round's committed (2xx / PRG) write that carried a host-minted handle; `null` = none. */
  readonly write: RecordedProveExchange | null
  readonly personas: readonly StoredSinkPersona[]
  readonly surface: StoredSinkSurface
}
const NOTE_LABEL = 'stored_sink_auto_armer'
const declined = (reason: StoredSinkDecline): StoredSinkPlan => ({ kind: 'declined', reason })

type SinkPersonaInfo = PrivilegePersona & {
  readonly tenant: string | null
  readonly seedMarkers?: readonly string[] | undefined
}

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
    tenant: p.tenant,
    privilege: declaredPersonaPrivilege(p),
    rank: declaredPersonaRank(p),
    distinctFromActor: distinctPrincipals(writer, browserPrincipalOf(p.id, credentialOf, null)),
    roundVisible: visible.has(p.id),
    seedMarkers: p.seedMarkers ?? [],
  }))
}

const isAnonymousWrite = (write: RecordedProveExchange): boolean =>
  canonicalPersonaId(write.actorPersona) === ANONYMOUS_PERSONA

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

/** `personas` with those of the write's own tenant first, otherwise in the given order. */
function tenantMatchedFirst(
  write: RecordedProveExchange,
  personas: readonly StoredSinkPersona[],
): readonly StoredSinkPersona[] {
  const other = (p: StoredSinkPersona): number =>
    Number(p.tenant === null || p.tenant !== write.actorTenant)
  return personas.toSorted((a, b) => other(a) - other(b))
}

/** When a `low` replant account must be a proven other principal than the writer: before the send, or on its replay. */
type ReplantDistinctness = 'attested' | 'on_replay'

/**
 * The write's own tenant first; within a tenant tier `anon` (wire-attested credential-free), then distinct `low`
 * writers by ascending declared rank. A candidate the write would make touch another persona's seed is skipped. An
 * anonymous write has no principal to compare: every `low` account is distinct from it, and no `anon` one is. An account
 * that sent nothing yet has no attested credential to compare: `on_replay` plans it, and its sender judges the replay.
 */
function replantPlan(
  write: RecordedProveExchange,
  personas: readonly StoredSinkPersona[],
  distinct: ReplantDistinctness,
): StoredSinkPlan {
  const order = (p: StoredSinkPersona): number =>
    p.privilege === 'anon' ? -1 : (p.rank ?? Number.MAX_SAFE_INTEGER)
  const anonymous = isAnonymousWrite(write)
  const isOtherWriter = (p: StoredSinkPersona): boolean =>
    anonymous
      ? p.privilege === 'low'
      : p.privilege === 'anon' ||
        (p.privilege === 'low' && (p.distinctFromActor || distinct === 'on_replay'))
  const writers = personas
    .filter(p => p.roundVisible && p.id !== write.actorPersona && isOtherWriter(p))
    .sort((a, b) => order(a) - order(b))
  if (writers.length === 0) return declined('no_low_or_anon_writer')
  const planes = planesOf(write)
  const carried = personas.filter(p =>
    p.seedMarkers.some(m => m.length > 0 && planes.some(v => v.includes(m))),
  )
  const steps = tenantMatchedFirst(write, writers)
    .filter(w => carried.every(p => p.id === w.id))
    .map(w => ({ kind: 'replant_as', persona: w.id, writeExchangeId: write.exchangeId }) as const)
  return steps.length === 0
    ? declined('write_carries_foreign_seed_marker')
    : { kind: 'steps', steps }
}

/** Refusals to bind the viewer of a stored view to a principal. */
const isViewerUnbound = (code: string): boolean =>
  code === 'clean_twin_not_viewer' || code === 'writer_viewer_persona_unattested'

/** A replay is an HTTP send: a WebSocket conversation's frames cannot be re-sent through it. */
const rodeWebsocket = (write: RecordedProveExchange): boolean => write.method === WS_EXCHANGE_METHOD

/** The script's own credential would ride every replay: such a write is never replanted, nor is a WebSocket one. */
const guardedReplantPlan = (
  write: RecordedProveExchange,
  personas: readonly StoredSinkPersona[],
  distinct: ReplantDistinctness,
): StoredSinkPlan => {
  if (rodeWebsocket(write)) return declined('write_not_http_replayable')
  return hasCallerAuthHeaders(write)
    ? declined('write_carries_caller_auth_headers')
    : replantPlan(write, personas, distinct)
}

/** The visitor is a second principal only beside a signed-in writer of declared low privilege. */
function visitorPlan(
  write: RecordedProveExchange,
  personas: readonly StoredSinkPersona[],
  view: UncredentialedView,
): StoredSinkPlan {
  switch (view.kind) {
    case 'bare_beside_unbound_write':
      return isAnonymousWrite(write)
        ? guardedReplantPlan(write, personas, 'attested')
        : declined('writer_not_low')
    case 'bare': {
      const writer = personas.find(p => p.id === write.actorPersona)
      if (writer?.privilege !== 'low') return declined('writer_not_low')
      const { probeUrl, twinUrl } = view
      const kind = 'revisit_as_visitor'
      return { kind: 'steps', steps: [{ kind, persona: ANONYMOUS_PERSONA, probeUrl, twinUrl }] }
    }
    default:
      return assertNever(view, 'UncredentialedView')
  }
}

/** An outbound-callback rejection that a second principal's trigger could answer. */
export const asksForPrincipalBTrigger = (code: string): boolean =>
  code === 'trigger_is_actor' || code === 'oob_control_trigger_missing'

/** An outbound-callback rejection for nothing but the privilege of whoever chose the address. */
export const asksForLowerPrivilegeWriter = (code: string): boolean =>
  code === ('oob_internal_writer_privileged' satisfies OobWriterReject)

/** The re-arm a reject code asks for on its surface, before the round's write is read. */
type StoredSinkRearm =
  | { readonly kind: 'not_rearmable' }
  | { readonly kind: 'render_as' }
  | { readonly kind: 'replant_as'; readonly distinct: ReplantDistinctness }
  | { readonly kind: 'render_then_replant' }
  | { readonly kind: 'visitor'; readonly view: UncredentialedView }
  | { readonly kind: 'retrigger_as'; readonly triggers: readonly RecordedProveExchange[] }

function rearmOf(code: string, surface: StoredSinkSurface): StoredSinkRearm {
  switch (surface.kind) {
    case 'browser': {
      if (code === 'frame_is_writer_self_render') return { kind: 'render_as' }
      // A script page bypassed the host sweep (and its pre-write twins): render the created document / parent
      // collection as `principal_b`, the sweep pairing it with that viewer's own pre-write clean twin.
      const sweepable = code === 'binding_not_invoked' || code === 'browser_exec_clean_twin_missing'
      if (sweepable && surface.probeSource === 'script_page') return { kind: 'render_as' }
      const { view } = surface
      if (code === 'xss_stored_privileged_writer' || code === 'xss_stored_writer_undeclared')
        return view.kind === 'writer_self'
          ? { kind: 'render_then_replant' }
          : { kind: 'replant_as', distinct: 'attested' }
      return isViewerUnbound(code) && 'probeUrl' in view
        ? { kind: 'visitor', view }
        : { kind: 'not_rearmable' }
    }
    case 'oob':
      if (asksForLowerPrivilegeWriter(code)) return { kind: 'replant_as', distinct: 'on_replay' }
      return asksForPrincipalBTrigger(code)
        ? { kind: 'retrigger_as', triggers: surface.triggers }
        : { kind: 'not_rearmable' }
    default:
      return assertNever(surface, 'StoredSinkSurface')
  }
}

/**
 * Plan the host re-arm of an unconfirmed stored round (pure). The reject code is read first: a round no re-arm answers is
 * never counted as one that lacks a committed write.
 */
export function planStoredSinkArm(input: StoredSinkPlanInput): StoredSinkPlan {
  const { rejectCode, write, personas, surface } = input
  if (rejectCode === null) return declined('round_confirmed')
  const rearm = rearmOf(rejectCode, surface)
  if (rearm.kind === 'not_rearmable') return declined('reject_not_rearmable')
  if (write === null) return declined('no_host_minted_committed_write')
  const asPrincipalB = (kind: 'render_as' | 'retrigger_as'): StoredSinkPlan => {
    const viewers = tenantMatchedFirst(
      write,
      personas.filter(p => p.roundVisible && p.distinctFromActor && p.id !== write.actorPersona),
    )
    return viewers.length === 0
      ? declined('no_distinct_principal')
      : { kind: 'steps', steps: viewers.map(p => ({ kind, persona: p.id })) }
  }
  // The kernel reads a stored write's HTTP status, and a WebSocket conversation has none: no render could confirm it.
  const renderPlan = (): StoredSinkPlan =>
    rodeWebsocket(write) ? declined('write_has_no_http_status') : asPrincipalB('render_as')
  switch (rearm.kind) {
    case 'render_as':
      return renderPlan()
    case 'replant_as':
      return guardedReplantPlan(write, personas, rearm.distinct)
    case 'render_then_replant': {
      const [render, replant] = [renderPlan(), guardedReplantPlan(write, personas, 'attested')]
      if (render.kind === 'declined') return replant
      return replant.kind === 'declined'
        ? render
        : { kind: 'steps', steps: [...render.steps, ...replant.steps] }
    }
    case 'visitor':
      return visitorPlan(write, personas, rearm.view)
    case 'retrigger_as':
      if (rodeWebsocket(write)) return declined('write_not_http_replayable')
      return [write, ...rearm.triggers].some(hasCallerAuthHeaders)
        ? declined('write_carries_caller_auth_headers')
        : asPrincipalB('retrigger_as')
    default:
      return assertNever(rearm, 'StoredSinkRearm')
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
  /** The parent round's judged view (the planned surface's). */
  readonly view: StoredSinkView
  /**
   * The parent round's host render sweep (`sweptNavigationsOf`) with `principal_b` pinned to `persona`, paired with
   * its pre-write twins; `null` = no browser, no write, or nothing rendered.
   */
  readonly sweepAs: (state: RoundState, persona: string) => Promise<SweptPair | null>
  /**
   * The parent round's `probeUrl` opened now as `persona`, paired with that persona's own pre-write render of `twinUrl`;
   * `null` = no browser, no such render, or the page did not load.
   */
  readonly revisitAs: (
    state: RoundState,
    persona: string,
    view: BareView,
  ) => Promise<SweptPair | null>
  /** Seal a sub-round's `browser_exec` custody (never re-armed). */
  readonly seal: (sub: RoundState) => Promise<SealedBrowserExecRound>
  /** The kernel's verdict on a sealed sub-round, its effects dropped (the builder judges what it adopts). */
  readonly judge: (sealed: SealedBrowserExecRound) => RoundExecutionResult
  readonly mintNonce: (sub: RoundState) => BrowserExecNonceMintRecord
  readonly dispatch: (
    sub: RoundState,
    persona: string,
    req: ProveHttpRequest,
  ) => Promise<RecordedProveExchange>
  readonly onCounter: (name: string) => void
}

/**
 * The write replayed as sent by the script with ONLY its sink-nonce handle swapped for a fresh host mint, minus any
 * caller-set credential header (defense in depth: the planner already declines such a write).
 */
function replantRequest(
  write: RecordedProveExchange,
  from: string,
  to: string,
): Result<ProveHttpRequest, BodyNotBuilt> {
  const swap = (t: string): string => t.split(from).join(to)
  return mapResult(swapRecordedWireBody(write, swap), wire => ({
    method: write.method,
    url: swap(write.rawRequestUrl),
    headers: Object.fromEntries(
      Object.entries(write.rawRequestHeaders)
        .filter(([k]) => !isCredentialHeaderName(k))
        .map(([k, v]) => [k, swap(v)]),
    ),
    body: write.rawRequestBody === undefined ? undefined : swap(write.rawRequestBody),
    ...wire,
    role: 'setup',
  }))
}

/** What a step left: its sealed sub-round (`null`: nothing to settle) and whether the app committed its replant. */
interface ArmedStep {
  readonly sealed: SealedBrowserExecRound | null
  readonly committed: boolean
  readonly adopts: StoredSinkAdoption
}
const NOTHING_ARMED: ArmedStep = Object.freeze({
  sealed: null,
  committed: false,
  adopts: 'confirmation',
})

/** `sub` sealed on `persona`'s own view of the bare page; `null` = that view could not be rendered or paired. */
async function sealVisitorView(
  sub: RoundState,
  state: RoundState,
  persona: string,
  view: BareView,
  port: StoredSinkPort,
): Promise<ArmedStep | null> {
  const pair = await port.revisitAs(state, persona, view)
  if (pair === null) return null
  sub.browserAttestations.push(pair.probe, ...(pair.twin === null ? [] : [pair.twin]))
  const adopts = 'confirmation_or_twin_page_unproven'
  return { sealed: await port.seal(sub), committed: false, adopts }
}

/**
 * The replant of a write no persona is bound to, settled as the visitor: that visitor is a second principal beside the
 * `low` account that now wrote it. The page under test is the one the replant's own answer names where the script's write
 * named the judged page. `null` = the sub-round settles as any other replant.
 */
async function settleAsVisitor(
  sub: RoundState,
  write: RecordedProveExchange,
  sent: RecordedProveExchange,
  port: StoredSinkPort,
): Promise<ArmedStep | null> {
  const { view } = port
  if (view.kind !== 'bare_beside_unbound_write') return null
  const probeUrl = createdPageUrlOf(write, sent, view.probeUrl)
  if (probeUrl === null) return null
  recordProveNote(
    sub.notes,
    NOTE_LABEL,
    `host re-armed the stored write: replant_as ${sent.actorPersona}, its page opened as the visitor`,
  )
  const page = { probeUrl, twinUrl: view.twinUrl }
  return sealVisitorView(sub, sub, ANONYMOUS_PERSONA, page, port)
}

/** One browser step on the isolated sub-round. */
async function armStep(
  state: RoundState,
  sub: RoundState,
  step: StoredSinkStep,
  port: StoredSinkPort,
): Promise<ArmedStep> {
  switch (step.kind) {
    case 'render_as': {
      const pair = await port.sweepAs(state, step.persona)
      if (pair === null) return NOTHING_ARMED
      sub.browserAttestations.push(pair.probe, ...(pair.twin === null ? [] : [pair.twin]))
      return { sealed: await port.seal(sub), committed: false, adopts: 'confirmation' }
    }
    case 'revisit_as_visitor':
      return (await sealVisitorView(sub, state, step.persona, step, port)) ?? NOTHING_ARMED
    case 'replant_as': {
      const write = state.exchanges.find(e => e.exchangeId === step.writeExchangeId)
      const from = state.browserExecNonces.find(m => write?.usedHandles.includes(m.handle))
      if (write === undefined || from === undefined) return NOTHING_ARMED
      // The account may not have sent anything yet: one read of the clean page lets the broker attest who it is, so the
      // replant's own pre-write twins are rendered for every viewer distinct from it.
      if (port.view.kind === 'bare_beside_unbound_write')
        await port.dispatch(sub, step.persona, {
          method: 'GET',
          url: port.view.twinUrl,
          role: 'setup',
        })
      const fresh = port.mintNonce(sub)
      const req = replantRequest(write, from.handle, fresh.handle)
      if (isErr(req)) {
        port.onCounter(`${STORED_SINK_COUNTER}.replant_body_not_built`)
        return NOTHING_ARMED
      }
      const sent = await port.dispatch(sub, step.persona, req.value)
      const committed = plantingWriteCommitOf(sent) !== null
      const visited = committed ? await settleAsVisitor(sub, write, sent, port) : null
      return visited === null
        ? { sealed: await port.seal(sub), committed, adopts: 'confirmation' }
        : { ...visited, committed }
    }
    case 'retrigger_as':
      // An outbound-callback trigger: the OOB host arms own it (`oob/host-arms.ts`), never a browser round.
      return NOTHING_ARMED
    default:
      return assertNever(step, 'StoredSinkStep')
  }
}

/**
 * Run the planned steps in order, each on its own isolated sub-round, until one confirms or commits its replant (a
 * second replant would only add state). A declined plan sends nothing.
 */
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
    const { committed, ...attempt } = await withHostSendScope(
      state,
      state.exchanges,
      port.onCounter,
      async sub => ({
        ...(await armStep(state, sub, step, port)),
        write,
        exchanges: sub.exchanges,
      }),
    )
    attempts.push(attempt)
    if (committed) break
    if (attempt.sealed !== null && confirmsPlannedWrite(port.judge(attempt.sealed), attempt)) break
  }
  return attempts
}
