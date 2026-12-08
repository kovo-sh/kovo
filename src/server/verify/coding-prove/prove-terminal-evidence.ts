/**
 * Terminal-oracle settlement for `CodingProveHost` rounds (`layer: verify`).
 *
 * Forwards ONLY genuine evidence the round recorded in the host fact log to the untouched confirmation
 * kernel, through the kernel's existing contracts:
 * - v8 families: `rawInput` role-field bindings (the script's declared `role` tag naming a kernel role
 *   field, bound to the recorded exchange id) plus `econCtx` (denied pre-chain controls, terminal hops,
 *   post-chain readbacks, cited ids, configured persona role labels);
 * - single-hop: `armOverrides` (denied controls -> `control`, declared probes -> `probe`) and
 *   `expectControlDenied` when at least one genuine denied control was recorded.
 *
 * A negative control is a recorded exchange the script tagged `role: 'control'` whose host-observed
 * status is an authorization denial (401/403/404). Nothing is ever synthesized: a `control`-tagged
 * exchange that was not denied is simply not forwarded as a control, and the kernel re-checks every
 * binding against the fact log.
 */
import type { HostFactLog } from '../../host-fact-log.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { oracleNotRoutableHint } from './prove-oracle-routing.ts'

/** Recorded round exchange fields terminal settlement reads. */
export interface TerminalEvidenceExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly actorPersona: string
  readonly actorRole: string | null
  readonly roleTag?: string | undefined
}

export interface TerminalSettlementResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly hint?: string | undefined
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
}

/** HTTP statuses the kernel's own access oracles treat as an authorization denial / non-disclosure. */
const DENIED_CONTROL_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])
/** Documented `kovo.http` role tags with fixed arm semantics (see the proof-script API preamble). */
const CONTROL_ROLE_TAG = 'control'
const PROBE_ROLE_TAG = 'probe'
const READBACK_ROLE_TAG = 'afterRead'
/** Pointer fields the host itself owns in `rawInput`; a role tag can never overwrite them. */
const HOST_OWNED_RAW_KEYS: ReadonlySet<string> = new Set(['hypothesis', 'opId', 'exchangeIds'])
/** Identifier-shaped role-field names only (no prototype keys, no paths). */
const ROLE_FIELD_SHAPE = /^[A-Za-z][A-Za-z0-9]*$/

export interface TerminalEvidence {
  /** Recorded (fact-log) exchange ids of the round, in round order. */
  readonly refs: readonly string[]
  /** Recorded `control`-tagged exchanges whose observed status is a denial. */
  readonly negativeControlIds: readonly string[]
  /** Declared kernel role field -> recorded exchange id (first declaration wins). */
  readonly roleBindings: Readonly<Record<string, string>>
  readonly armOverrides: ReadonlyMap<string, ImpactStep['arm']>
  readonly termHopIds: readonly string[]
  readonly readbackIds: readonly string[]
  /** Configured persona id -> configured role (host-attested persona metadata, never inferred). */
  readonly personaRoleLabels: Readonly<Record<string, string>>
}

export function collectTerminalEvidence(
  exchanges: readonly TerminalEvidenceExchange[],
  isRecorded: (exchangeId: string) => boolean,
): TerminalEvidence {
  const recorded = exchanges.filter(e => isRecorded(e.exchangeId))
  const negativeControlIds: string[] = []
  const termHopIds: string[] = []
  const readbackIds: string[] = []
  const roleBindings: Record<string, string> = {}
  const armOverrides = new Map<string, ImpactStep['arm']>()
  const personaRoleLabels: Record<string, string> = {}
  for (const e of recorded) {
    const tag = e.roleTag
    const isControl = tag === CONTROL_ROLE_TAG && DENIED_CONTROL_STATUSES.has(e.status)
    if (isControl) {
      negativeControlIds.push(e.exchangeId)
      armOverrides.set(e.exchangeId, 'control')
    } else if (tag === READBACK_ROLE_TAG) {
      readbackIds.push(e.exchangeId)
    } else if (tag !== CONTROL_ROLE_TAG) {
      termHopIds.push(e.exchangeId)
      if (tag === PROBE_ROLE_TAG) armOverrides.set(e.exchangeId, 'probe')
    }
    if (
      tag !== undefined &&
      ROLE_FIELD_SHAPE.test(tag) &&
      !HOST_OWNED_RAW_KEYS.has(tag) &&
      !(tag in Object.prototype) &&
      !Object.hasOwn(roleBindings, tag)
    ) {
      roleBindings[tag] = e.exchangeId
    }
    if (e.actorRole !== null && !(e.actorPersona in Object.prototype)) {
      personaRoleLabels[e.actorPersona] = e.actorRole
    }
  }
  return {
    refs: recorded.map(e => e.exchangeId),
    negativeControlIds,
    roleBindings,
    armOverrides,
    termHopIds,
    readbackIds,
    personaRoleLabels,
  }
}

export interface TerminalSettlementDeps {
  readonly kernel: BoundKernel
  readonly factLog: HostFactLog | undefined
  readonly recordedIds: ReadonlySet<string> | undefined
  readonly runId: string
  readonly kernelVulnClassOf: (oracle: string) => string | null
}

function settled(
  res: { readonly confirmed: boolean; readonly reason: string },
  oracle: string,
  refs: readonly string[],
  pathTemplate: string | undefined,
): TerminalSettlementResult {
  return res.confirmed
    ? {
        confirmed: res.confirmed,
        pathTemplate,
        reasonCode: res.reason,
        receipt: { oracle, exchangeIds: [...refs] },
      }
    : { confirmed: false, pathTemplate, failedStage: res.reason, reasonCode: res.reason }
}

/** Settle a terminal-routed oracle strictly through the confirmation kernel. */
export function settleTerminalOracle(
  deps: TerminalSettlementDeps,
  input: { readonly oracle: string; readonly hypothesis?: string; readonly opId?: string },
  exchanges: readonly TerminalEvidenceExchange[],
  pathTemplate: string | undefined,
): TerminalSettlementResult {
  const { factLog, recordedIds } = deps
  if (!factLog || exchanges.length === 0) {
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'oracle_not_routable',
      reasonCode: 'oracle_not_routable',
      hint: `Oracle "${input.oracle}" requires recorded fact-log evidence.`,
    }
  }
  const ev = collectTerminalEvidence(exchanges, id => !recordedIds || recordedIds.has(id))
  const refs = ev.refs
  if (refs.length === 0) {
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'evidence_not_in_fact_log',
      reasonCode: 'evidence_not_in_fact_log',
    }
  }
  const claimedDelta = input.hypothesis ?? `Verified ${input.oracle}`
  const policy = { runId: deps.runId, allowedExchangeIds: new Set(refs) }
  const v8Family = deps.kernel.terminalOracles
    .listRegisteredV8Families()
    .find(f => f === input.oracle)
  if (v8Family !== undefined) {
    const res = deps.kernel.evaluateTerminalOracle(
      factLog,
      {
        kind: 'v8_family',
        family: v8Family,
        rawInput: {
          ...ev.roleBindings,
          hypothesis: claimedDelta,
          opId: input.opId ?? null,
          exchangeIds: [...refs],
        },
        econCtx: {
          preChainControlExchangeIds: ev.negativeControlIds,
          termHopExchangeIds: ev.termHopIds,
          postChainReadbackExchangeIds: ev.readbackIds,
          citedExchangeIds: refs,
          personaRoleLabels: ev.personaRoleLabels,
        },
      },
      policy,
    )
    return settled(res, input.oracle, refs, pathTemplate)
  }
  const vulnClass = deps.kernelVulnClassOf(input.oracle)
  if (vulnClass === null) {
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'oracle_not_routable',
      reasonCode: 'oracle_not_routable',
      hint: oracleNotRoutableHint(input.oracle),
    }
  }
  const last = exchanges[exchanges.length - 1]!
  const res = deps.kernel.evaluateTerminalOracle(
    factLog,
    {
      kind: 'single_hop',
      receipt: {
        vulnClass,
        target: { origin: last.origin, method: last.method, pathAndQuery: last.pathAndQuery },
        exchangeIds: [...refs],
        claimedDelta,
        ...(ev.negativeControlIds.length > 0 ? { expectControlDenied: true } : {}),
      },
      ...(ev.armOverrides.size > 0 ? { armOverrides: ev.armOverrides } : {}),
    },
    policy,
  )
  return settled(res, input.oracle, refs, pathTemplate)
}
