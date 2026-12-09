/**
 * Explicit `CodingProveHost` seam ports (SEAM-ADT-AUDIT): the fact-log evidence binding terminal settlement reads and
 * the round session-jar disposal. Neither is optional: a caller either binds a recording fact log (plus the exchange ids
 * its transport recorded) or states why none exists, and a terminal round under an `unbound` binding settles as the
 * glue code `fact_log_unbound` (never `refuted`, so a Gate-6 retest can never report a false `fixed`).
 */
import { assertNever } from '../../run-status.ts'
import { HostFactLog, type HostExchangeFact } from '../../host-fact-log.ts'
import { createKernel, type BoundKernel } from '../../kernel/index.ts'
import type { LiveDynamicDenialWitness } from '../inline/live-dynamic-role-premises.ts'
import type { CodingProveHostOptions } from './prove-host.ts'
import type { HostOobCollectorCustody } from './support/oob-custody-assembly.ts'

/** Host machine code for a terminal round settled without a bound fact log (host wiring defect, glue class). */
export const FACT_LOG_UNBOUND = 'fact_log_unbound'

/**
 * The prove host's fact-log custody. `recorded`: the run fact log plus EXACTLY the exchange ids the host's transport
 * recorded into it (terminal evidence only ever cites these). `unbound`: no recording fact log exists for this host.
 */
export type ProveEvidenceBinding =
  | {
      readonly kind: 'recorded'
      readonly factLog: HostFactLog
      readonly recordedIds: ReadonlySet<string>
    }
  | { readonly kind: 'unbound'; readonly reason: string }

/** The bound fact log, else `undefined` for an `unbound` binding (exhaustive over the ADT). */
export function evidenceFactLog(evidence: ProveEvidenceBinding): HostFactLog | undefined {
  switch (evidence.kind) {
    case 'recorded':
      return evidence.factLog
    case 'unbound':
      return undefined
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
}

/**
 * The ONE confirmation kernel a composition root binds into its prove host. Engine / remediation roots may not
 * value-import `kernel/**`, so they mint it here (verify layer) once per host and pass it explicitly.
 */
export const createProveHostKernel = (): BoundKernel => createKernel()

/**
 * A fresh recording fact log for a prove host whose root owns no run fact log (Gate-6 retest trial). Remediation roots
 * may not import `verify/compiler`, so they mint it here alongside the kernel.
 */
export const createProveHostFactLog = (): HostFactLog => new HostFactLog()

/** Round-end disposal of a round-isolated `session` jar key (`explore:<n>`, `r1:<n>`, `r2:<n>`). */
export type ProveSessionEnd = (session: string) => void

/**
 * The prove host holds no session jars of its own: the transport (the run broker) owns every round session jar and
 * releases it with its per-run state, so round end has nothing host-side to dispose.
 */
export const NO_SESSION_JARS: ProveSessionEnd = () => undefined

/** Host-recorded same-tenant role-denial witnesses (RBAC premise source when the script declares none). */
export type ProveRoleWitnesses = (filter?: {
  readonly origin?: string
  readonly tenant?: string
  readonly memberCredKey?: string
}) => readonly LiveDynamicDenialWitness[]

/**
 * The run's live role-denial ledger: `bound` reads host-recorded same-tenant denial witnesses; `unavailable` means an
 * RBAC round settles only on its declared role premise (no silent empty-ledger fallback).
 */
export type ProveRoleWitnessPort =
  | { readonly kind: 'bound'; readonly witnesses: ProveRoleWitnesses }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * No live role-denial ledger backs this host: an RBAC round settles only on its declared (persisted) role premise, and
 * without one the kernel's premise gap stays inconclusive (`premise_gap`), never a refutation.
 */
export const NO_ROLE_DENIAL_WITNESSES: ProveRoleWitnessPort = {
  kind: 'unavailable',
  reason: 'no_live_role_denial_ledger',
}

/** Response header carrying the fact-log exchange id a recording transport assigned to the hop. */
const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'

type ProveSend = CodingProveHostOptions['send']

/**
 * Bind a transport that records every hop into `factLog` (and stamps its id on `x-kovo-exchange-id`) as `recorded`
 * evidence: only ids the transport returned AND the fact log holds join `recordedIds`, so an unrecorded or synthesized
 * exchange id can never become terminal evidence. The set lives exactly as long as the returned send / binding.
 */
export function bindRecordedEvidence(
  factLog: HostFactLog,
  send: ProveSend,
): { readonly send: ProveSend; readonly evidence: ProveEvidenceBinding } {
  const recordedIds = new Set<string>()
  const recording: ProveSend = async (persona, req, signal, custody) => {
    const res = await send(persona, req, signal, custody)
    const id = res.headers[EXCHANGE_ID_HEADER]
    if (id !== undefined && factLog.getExchange(id) !== undefined) recordedIds.add(id)
    return res
  }
  return {
    send: send.byteBodies === true ? Object.assign(recording, { byteBodies: true }) : recording,
    evidence: { kind: 'recorded', factLog, recordedIds },
  }
}

/** Carrier shape of a host-minted OOB canary: `live` = a fetchable callback URL, `inert` = the bare (non-fetching) token. */
/** `json` = a live carrier whose broker readback is served as JSON (`<broker>/r/<token>.json`). */
export type ProveOobCarrier = 'live' | 'json' | 'inert'

/** One run-bound broker canary minted for `kovo.mint('oobCanary')`: `value` is what the script's handle substitutes to. */
export interface ProveOobMint {
  readonly token: string
  readonly carrier: ProveOobCarrier
  readonly value: string
}

/** One host-observed broker callback on a minted token (never script-supplied). */
export interface ProveOobCallback {
  readonly token: string
  readonly protocol: string
  readonly receivedAtMs: number
}

/**
 * The prove host's OOB custody (SEAM-ADT-AUDIT). `bound`: the run's canary broker mints routable run-bound callback
 * canaries, drains their callbacks (bounded by `deadlineMs` / `signal`) and exposes run-scoped collector custody for the
 * kernel's `oob_custody` oracle. `unavailable`: no broker backs this host; `kovo.mint('oobCanary')` keeps its opaque
 * handle and an OOB-rule round settles as the glue code `verify_backend_unavailable` (never a refutation).
 */
export type ProveOobCustodyPort =
  | {
      readonly kind: 'bound'
      readonly mintOobCallback: (carrier: ProveOobCarrier) => ProveOobMint
      readonly drainOobEvents: (
        tokens: readonly string[],
        bound: { readonly deadlineMs: number; readonly signal: AbortSignal },
      ) => Promise<readonly ProveOobCallback[]>
      readonly collector: (
        sessionExchanges: () => readonly Readonly<HostExchangeFact>[],
      ) => HostOobCollectorCustody
    }
  | { readonly kind: 'unavailable'; readonly reason: string }
