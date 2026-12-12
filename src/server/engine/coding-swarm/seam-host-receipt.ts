/**
 * Direct `FindingSink` persistence of a `CodingProveHost` kernel confirmation (Bitter-Lesson Purge #3 Lens 02): a
 * 2-round proof-script confirmation (`settlement: 'two_round'`) or a single-hop `kernel.prove` confirmation
 * (`settlement: 'single_hop'`) — the seam's ONE settlement path (no `verifyFinding` re-settlement).
 * Any canonical prove route (`cross_tenant_read` ... `auth_state_machine`) persists under the class the kernel
 * settled — the route's kernel vulnClass or a host-settled sub-class (`sqli_error`, `nosqli`, `cmdi`, ...) —
 * attributed verbatim; an exact-id kernel class the host settles outside the route table (registered v8 family or
 * terminal oracle spec) persists under its own id. The untouched confirmation kernel already confirmed over
 * host-recorded fact-log exchanges, so this projects that receipt onto the run's one persistence authority. It never
 * adjudicates and never mints a verdict: the kernel's own `confirmed` is relayed verbatim, and a receipt the kernel did
 * not confirm, naming no canonical route, citing no exchange, or citing ANY exchange, OOB event (or a decisive probe)
 * absent from the run fact log fails closed (`null`, nothing persisted). The kernel-cited OOB event ids and the
 * host-resolved actor of the decisive probe persist on the receipt, so CVSS never scores an authenticated actor `PR:N`.
 */
import { httpMethods, type HttpMethod } from '../../../domain.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import {
  buildConfirmedProbeReplaySpec,
  calibratedConfirmedSeverity,
  kernelCustodyReceiptRow,
  type KernelCustodyActor,
} from '../../verify/confirmed-finding-copy.ts'
import type { ConfirmedFindingRef, FindingSink } from '../../verify/finding-sink.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/index.ts'
import { createProveHostKernel } from '../../verify/coding-prove/prove-host-ports.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import { agentProofAttribution } from '../../verify/inline/exec-verify-finding-identity.ts'
import { resolveConfirmedOpId } from '../../verify/confirmed-finding-identity.ts'

/** One host-confirmed prove receipt, as the seam kernel port hands it over (host facts only, no worker prose). */
export interface HostConfirmedProofReceipt {
  /** Canonical prove route, or an exact-id kernel class outside the route table; an alias or unknown name fails closed. */
  readonly oracle: string
  /** The confirming round's settled class (route kernel vulnClass or sub-class): the persisted finding's class. */
  readonly vulnClass: string
  /** The prove host kernel's own 2-round verdict, relayed verbatim (never minted here); `false` fails closed. */
  readonly confirmed: boolean
  /** Kernel confirmation code of the confirming round. */
  readonly reasonCode: string
  /** Host exchange ids both confirming rounds cited (fact-log ids); every one must be recorded in the run fact log. */
  readonly exchangeIds: readonly string[]
  /** Host OOB callback event ids the confirming rounds' kernel receipts cited; every one must be in the run fact log. */
  readonly oobEventIds: readonly string[]
  /** What the persisted finding is attributed to (decisive probe exchange, executing page, or last cited exchange). */
  readonly target: HostReceiptTarget
  readonly hypothesis?: string
  /** How the kernel confirmed it: 2 isolated proof-script rounds, or one single-hop `kernel.prove` settlement. */
  readonly settlement: HostReceiptSettlement
}

export type HostReceiptSettlement = 'two_round' | 'single_hop'

/** The host-attested page a `browser_exec` probe navigation executed on (concrete path, sink nonce masked). */
export interface HostReceiptExecutingPage {
  readonly navigationId: string
  readonly origin: string
  readonly path: string
}

/**
 * Attribution target of a confirmed receipt. `browser_exec` confirms on a navigation, so its finding names the
 * executing page (never an HTTP hop that merely came last); every other route names its decisive probe exchange, else
 * the last cited exchange. `unattributed`: the round named an executing page the host cannot read (fails closed).
 */
export type HostReceiptTarget =
  | { readonly kind: 'probe_exchange'; readonly exchangeId: string }
  | { readonly kind: 'executing_page'; readonly page: HostReceiptExecutingPage }
  | { readonly kind: 'last_cited_exchange' }
  | { readonly kind: 'unattributed' }

const isNonEmptyString = (v: unknown): v is string => typeof v === 'string' && v.length > 0

function executingPageOf(raw: unknown): HostReceiptExecutingPage | null {
  if (raw === null || typeof raw !== 'object') return null
  const { navigationId, origin, path } = raw as Record<string, unknown>
  if (!isNonEmptyString(navigationId) || !isNonEmptyString(origin) || !isNonEmptyString(path)) {
    return null
  }
  if (!/^https?:\/\//i.test(origin) || !URL.canParse(origin) || new URL(origin).origin !== origin) {
    return null
  }
  return path.startsWith('/') ? { navigationId, origin, path } : null
}

/**
 * The attribution target of a 2-round proof: the confirming round's host-recorded executing page when its settlement
 * named one, else the host's decisive probe exchange, else the last cited exchange.
 */
export function hostReceiptTargetOf(
  confirmingRound: Readonly<Record<string, unknown>> | null,
  probeExchangeId: string | null,
): HostReceiptTarget {
  if (confirmingRound && Object.hasOwn(confirmingRound, 'executingPage')) {
    const page = executingPageOf(confirmingRound['executingPage'])
    return page ? { kind: 'executing_page', page } : { kind: 'unattributed' }
  }
  return probeExchangeId
    ? { kind: 'probe_exchange', exchangeId: probeExchangeId }
    : { kind: 'last_cited_exchange' }
}

/** Receipt prose for each settlement kind (reason / severity rationale / recheck), never a hard-coded round count. */
function settlementCopy(r: HostConfirmedProofReceipt): {
  readonly confirmedBy: string
  readonly rationale: string
  readonly recheck: string
} {
  switch (r.settlement) {
    case 'two_round':
      return {
        confirmedBy: `Confirmed by the coding prove host kernel (${r.oracle}) in 2 isolated rounds`,
        rationale: `Confirmed 2x by the coding prove host confirmation kernel (${r.oracle}).`,
        recheck: `Re-run the stored proof script (kovo.prove ${r.oracle}) for two isolated host rounds.`,
      }
    case 'single_hop':
      return {
        confirmedBy: `Confirmed by the coding prove host kernel (${r.oracle}) in a single-hop settlement`,
        rationale: `Confirmed by the coding prove host confirmation kernel (${r.oracle}) over recorded exchanges.`,
        recheck: `Re-send the cited exchanges and re-settle them with kernel.prove (${r.oracle}).`,
      }
    default: {
      const unknown: never = r.settlement
      throw new Error(`Unknown host receipt settlement: ${String(unknown)}`)
    }
  }
}

export type PersistHostConfirmedReceipt = (
  receipt: HostConfirmedProofReceipt,
) => ConfirmedFindingRef | null

/** Bind the run's `FindingSink`, fact log and secrets into the seam's direct host-receipt persistence port. */
export function bindHostReceiptPersistence(deps: {
  readonly sink: FindingSink
  readonly factLog: HostFactLog
  readonly secrets: readonly NamedSecret[]
}): PersistHostConfirmedReceipt {
  const kernel = createProveHostKernel()
  return receipt => persistHostConfirmedReceipt({ ...deps, kernel }, receipt)
}

/**
 * The receipt names an identity the prove host settles: a canonical route, or — outside the route table — an exact-id
 * kernel class (registered v8 family or terminal oracle spec) persisted under itself. Aliases and unknown ids fail closed.
 */
function isHostSettledIdentity(kernel: BoundKernel, r: HostConfirmedProofReceipt): boolean {
  const route = resolveOracleRoute(r.oracle)
  if (route) return route.canonical === r.oracle
  if (r.vulnClass !== r.oracle) return false
  const oracles = kernel.terminalOracles
  return (
    oracles.listRegisteredV8Families().some(f => f === r.oracle) ||
    oracles.resolveOracleSpec({ vulnClass: r.oracle }) !== null
  )
}

/** Host-resolved privilege of the decisive probe's actor (fact-log persona identity; never a worker claim). */
function custodyActorOf(target: Readonly<HostExchangeFact> | undefined): KernelCustodyActor {
  const privilege = target?.actorPrivilege ?? target?.actorRole
  return privilege ? { kind: 'attested', privilege } : { kind: 'unattested' }
}

/** The resolved attribution of a receipt: the persisted finding's request target, actor and operation key. */
interface ResolvedReceiptTarget {
  readonly origin: string
  readonly pathAndQuery: string
  readonly method: string
  readonly actor: KernelCustodyActor
  readonly operationKey: string | undefined
}

/**
 * Resolve `r.target` against the run fact log. A `browser_exec` route attributes only to its executing page and an
 * executing page only to a `browser_exec` route (an HTTP hop is never the page that executed); a decisive probe
 * absent from the fact log, or an unattributed page, fails closed (`null`).
 */
function resolveReceiptTarget(
  r: HostConfirmedProofReceipt,
  factLog: HostFactLog,
  recorded: readonly Readonly<HostExchangeFact>[],
): ResolvedReceiptTarget | null {
  const browserExec = resolveOracleRoute(r.oracle)?.settlement === 'browser_exec'
  const ofExchange = (fact: Readonly<HostExchangeFact> | undefined) =>
    fact && !browserExec
      ? {
          origin: fact.origin,
          pathAndQuery: fact.pathAndQuery,
          method: fact.method,
          actor: custodyActorOf(fact),
          operationKey: fact.operation.operationKey,
        }
      : null
  const t = r.target
  switch (t.kind) {
    case 'probe_exchange':
      return ofExchange(factLog.getExchange(t.exchangeId))
    case 'last_cited_exchange':
      return ofExchange(recorded.at(-1))
    case 'executing_page':
      // The executing page is a GET navigation; its actor is the planting write's (the cited exchange), if any.
      return browserExec
        ? {
            origin: t.page.origin,
            pathAndQuery: t.page.path,
            method: 'GET',
            actor: custodyActorOf(recorded.at(-1)),
            operationKey: undefined,
          }
        : null
    case 'unattributed':
      return null
    default: {
      const unknown: never = t
      throw new Error(`Unknown host receipt target: ${JSON.stringify(unknown)}`)
    }
  }
}

function persistHostConfirmedReceipt(
  deps: {
    readonly sink: FindingSink
    readonly factLog: HostFactLog
    readonly secrets: readonly NamedSecret[]
    readonly kernel: BoundKernel
  },
  r: HostConfirmedProofReceipt,
): ConfirmedFindingRef | null {
  if (!r.confirmed || !isHostSettledIdentity(deps.kernel, r)) return null
  const secrets = [...deps.secrets]
  // Every cited Round-1 / Round-2 exchange must be host-recorded: a forged or dropped id is never silently skipped.
  const cited = [...new Set(r.exchangeIds)]
  if (cited.length === 0 || cited.some(id => !deps.factLog.getExchange(id))) return null
  const oobEventIds = [...new Set(r.oobEventIds)]
  if (oobEventIds.some(id => !deps.factLog.getOobEvent(id))) return null
  const recorded = deps.factLog.orderedExchanges(cited)
  const exchangeIds = recorded.map(f => f.exchangeId)
  const target = resolveReceiptTarget(r, deps.factLog, recorded)
  if (!target) return null
  const { origin, pathAndQuery } = target
  const upper = target.method.toUpperCase()
  // Kernel-recorded wire verbs outside the replay-spec vocabulary fail closed (never re-labelled as another verb).
  if (!(httpMethods as readonly string[]).includes(upper)) return null
  const method = upper as HttpMethod
  const attribution = agentProofAttribution(r.vulnClass)
  const copy = settlementCopy(r)
  const reason = redact(`${copy.confirmedBy}: ${r.reasonCode}`, secrets)
  const title = redact(
    r.hypothesis?.trim() || `${attribution.label} on ${method} ${pathAndQuery.split('?')[0]}`,
    secrets,
  )
  const receipt = kernelCustodyReceiptRow({
    vulnClass: r.vulnClass,
    target: { origin, method, pathAndQuery },
    exchangeIds,
    oobEventIds,
    actor: target.actor,
    confirmed: r.confirmed,
    rule: `coding_prove:${r.oracle}`,
    reason,
    observed: r.reasonCode,
  })
  const replaySpec = buildConfirmedProbeReplaySpec({
    origin,
    method,
    pathAndQuery,
    stepDescription: `${method} ${pathAndQuery} (${r.oracle})`,
    title,
    category: attribution.category,
    cwe: attribution.cwe,
    severity: calibratedConfirmedSeverity({
      vulnClass: r.vulnClass,
      method,
      receipt,
      hostCustody: true,
    }),
    severityRationale: copy.rationale,
    impact: attribution.impact || reason,
    remediation: attribution.remediation,
    recheckInstructions: copy.recheck,
  })
  // Host-stamped operation identity (shared decoder): distinct operations on one multiplexed URL never collapse.
  const opId = resolveConfirmedOpId({ endpoint: target.operationKey })
  return deps.sink.confirm({
    kind: 'kernel',
    origin,
    method,
    path: pathAndQuery,
    ...(opId ? { opId } : {}),
    vulnClass: r.vulnClass,
    sourceOrigins: [...new Set([origin, ...recorded.map(f => f.origin)])],
    receipt,
    artifact: {
      title: `coding prove host · ${r.oracle} · ${method} ${pathAndQuery}`,
      payload: {
        oracle: r.oracle,
        vulnClass: r.vulnClass,
        reasonCode: r.reasonCode,
        settlement: r.settlement,
        exchangeIds,
        oobEventIds,
      },
    },
    replaySpec,
    finding: {
      title,
      status: 'confirmed',
      severity: replaySpec.severity,
      reason,
      remediation: replaySpec.remediation,
      impact: replaySpec.impact,
      recheck: replaySpec.recheckInstructions,
      category: attribution.category,
      cwe: attribution.cwe,
      confidence: 'high',
      verificationTier: 'runtime_confirmed',
      verification: reason,
      exchangeIds,
    },
  })
}
