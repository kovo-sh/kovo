/**
 * Single-hop proof settlement over the run's `HostFactLog` (never mints verdicts) — THE one `kernel.prove` primitive
 * shared by the hosted runtime and the seam kernel port (`settleSingleHopProve`).
 *
 * Derives a single-hop receipt (target, cited exchange ids, resource tenant) and per-exchange probe / control arm
 * overrides from host-recorded facts only, then settles it directly through the untouched kernel's
 * `evaluateTerminalOracle`. Authz oracles (every tenancy / RBAC route alias) never promote an authorized control actor
 * into a probe, so a clean twin (cross-tenant 403, same-tenant privileged read only) fails closed.
 */
import type { RuntimeProveInput, RuntimeProveResult } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import {
  describeOracles,
  oracleNotRoutableHint,
  resolveKernelVulnClass,
  resolveOracleRoute,
} from './prove-oracle-routing.ts'
import type { DeclaredPersonaPrivilege } from './prove-persona-privilege.ts'
import { machineCode } from './prove-terminal-evidence.ts'

export interface SingleHopProofInput {
  /** Kernel vulnClass (route-resolved) the receipt claims. */
  readonly oracle: string
  readonly hypothesis: string
  readonly opId: string | null
  /** De-duplicated host exchange ids, every one already recorded in `factLog`. */
  readonly evidenceRefs: readonly string[]
}

export interface SingleHopProofContext {
  readonly runId: string
  readonly origin: string
  readonly factLog: HostFactLog
  readonly kernel: BoundKernel
  /** Host-declared privilege of a configured persona (`personaPrivilegeLookup`); arm roles never read role labels. */
  readonly personaPrivilegeOf: (persona: string) => DeclaredPersonaPrivilege
}

const isAuthzSettlement = (route: { readonly settlement: string } | null): boolean =>
  route?.settlement === 'tenancy' || route?.settlement === 'intra_tenant_rbac'

/**
 * Authz oracles, by typed oracle-class membership: a tenancy / RBAC route alias (`cross_tenant_write`, `bfla`, ...) or a
 * kernel class settling under the same `ORACLE_SPEC_REGISTRY` spec as such a route's kernel vulnClass — fail closed on
 * clean twins.
 */
function isAuthzSingleHopOracle(kernel: BoundKernel, oracle: string): boolean {
  if (isAuthzSettlement(resolveOracleRoute(oracle))) return true
  const specs = kernel.terminalOracles
  const spec = specs.resolveOracleSpec({ vulnClass: oracle })
  return (
    spec !== null &&
    describeOracles().some(
      route =>
        isAuthzSettlement(route) &&
        specs.resolveOracleSpec({ vulnClass: route.kernelVulnClass })?.id === spec.id,
    )
  )
}

const isStatus2xx = (s: number | null): boolean => s !== null && s >= 200 && s < 300

function buildSingleHopProof(
  ctx: SingleHopProofContext,
  input: SingleHopProofInput,
): {
  readonly receipt: Record<string, unknown>
  readonly armOverrides: Map<string, ImpactStep['arm']>
  readonly attackerPersonas: readonly string[]
  /** The latest 2xx exchange the host armed `probe` (the decisive probe); `null` when no probe arm received a 2xx. */
  readonly probeExchangeId: string | null
} {
  const { factLog, origin } = ctx
  const facts = factLog.orderedExchanges(input.evidenceRefs)
  const privilegeOf = (actor: string | null | undefined): DeclaredPersonaPrivilege =>
    actor ? ctx.personaPrivilegeOf(actor) : 'anon'
  const last2xx = [...facts].reverse().find(f => isStatus2xx(f.status)) ?? facts[0]
  const armOverrides = new Map<string, ImpactStep['arm']>()
  const okTenants = [
    ...new Set(facts.filter(f => isStatus2xx(f.status) && f.actorTenant).map(f => f.actorTenant!)),
  ]
  const resourceTenant = okTenants[0]
  // Only a declared privileged persona is a privileged control and only a declared low one a probe; undeclared is neither.
  const hasHighPrivControl = facts.some(
    f =>
      isStatus2xx(f.status) &&
      privilegeOf(f.actor) === 'privileged' &&
      (!resourceTenant || f.actorTenant === resourceTenant),
  )
  const attackerPersonas = new Set<string>()
  let hasProbe = false
  for (const f of facts) {
    if (!f.actor || f.actor === 'anonymous') {
      armOverrides.set(f.exchangeId, 'control')
      continue
    }
    // Cross-tenant actor is ALWAYS the probe arm (even when it received 403/401 on a clean twin); a lower-privilege
    // actor in the same tenant is ALWAYS the probe arm when a privileged control exists.
    const crossTenant = Boolean(resourceTenant && f.actorTenant && f.actorTenant !== resourceTenant)
    if (crossTenant || (hasHighPrivControl && privilegeOf(f.actor) === 'low')) {
      armOverrides.set(f.exchangeId, 'probe')
      attackerPersonas.add(f.actor)
      hasProbe = true
      continue
    }
    armOverrides.set(f.exchangeId, 'control')
  }
  // Never promote an authorized control actor into a probe on authz oracles (fail closed on clean twins).
  if (!hasProbe && last2xx && !isAuthzSingleHopOracle(ctx.kernel, input.oracle)) {
    armOverrides.set(last2xx.exchangeId, 'probe')
    if (last2xx.actor && last2xx.actor !== 'anonymous') attackerPersonas.add(last2xx.actor)
  }
  const probe = facts.findLast(f => armOverrides.get(f.exchangeId) === 'probe' && isStatus2xx(f.status))
  return {
    probeExchangeId: probe?.exchangeId ?? null,
    receipt: {
      vulnClass: input.oracle,
      target: {
        origin,
        ...(last2xx?.method ? { method: last2xx.method } : {}),
        ...(last2xx?.pathAndQuery ? { pathAndQuery: last2xx.pathAndQuery } : {}),
      },
      exchangeIds: [...input.evidenceRefs],
      claimedDelta: input.hypothesis || `Verified ${input.oracle} on ${input.opId ?? origin}`,
      ...(resourceTenant ? { resourceTenant } : {}),
    },
    armOverrides,
    attackerPersonas: [...attackerPersonas],
  }
}

/** The kernel's single-hop verdict plus the host-armed decisive probe exchange it judged. */
function judgeSingleHopProof(
  ctx: SingleHopProofContext,
  input: SingleHopProofInput,
): {
  readonly verdict: ReturnType<BoundKernel['evaluateTerminalOracle']>
  readonly probeExchangeId: string | null
} {
  const { receipt, armOverrides, attackerPersonas, probeExchangeId } = buildSingleHopProof(ctx, input)
  const verdict = ctx.kernel.evaluateTerminalOracle(
    ctx.factLog,
    { kind: 'single_hop', receipt, armOverrides },
    {
      runId: ctx.runId,
      allowedExchangeIds: new Set(input.evidenceRefs),
      ...(attackerPersonas.length > 0 ? { attackerPersonas: [...attackerPersonas] } : {}),
    },
  )
  return { verdict, probeExchangeId }
}

/** Settle one single-hop proof directly through the kernel's terminal oracle (the kernel's verdict, relayed verbatim). */
export function evaluateSingleHopProof(
  ctx: SingleHopProofContext,
  input: SingleHopProofInput,
): ReturnType<BoundKernel['evaluateTerminalOracle']> {
  return judgeSingleHopProof(ctx, input).verdict
}

export interface SingleHopProveContext extends SingleHopProofContext {
  /** Whether `id` is a host-recorded exchange of the run's fact log (only those become terminal evidence). */
  readonly isRecorded: (exchangeId: string) => boolean
}

/** A `kernel.prove` rejection; `hint` rides along (JSON) so a misrouted oracle is recoverable in one turn. */
export type SingleHopProveRejection = RuntimeProveResult & { readonly hint?: string }

export type SingleHopProveSettlement =
  | {
      readonly kind: 'confirmed'
      /** Kernel verdict relayed verbatim, under the canonical oracle id and canonical (sorted) receipt id. */
      readonly result: RuntimeProveResult & { readonly receiptId: string }
      /** The class the kernel settled (registered v8 family, or the route-resolved single-hop vulnClass). */
      readonly vulnClass: string
      /** The de-duplicated, host-recorded evidence the kernel confirmed over. */
      readonly exchangeIds: readonly string[]
      /** Host-armed decisive probe exchange (its fact-log tenant seals a crossing); `null` for a v8 family / no 2xx probe. */
      readonly probeExchangeId: string | null
    }
  | { readonly kind: 'rejected'; readonly result: SingleHopProveRejection }

/**
 * Settle one `kernel.prove` call: validate the oracle, route it (registered v8 family, else the kernel vulnClass of the
 * name / its route), require every evidence ref in the fact log, then relay the kernel's own verdict
 * (`evaluateTerminalOracle` v8 family or `evaluateSingleHopProof`). Never mints a verdict; never persists.
 */
export function settleSingleHopProve(
  ctx: SingleHopProveContext,
  input: RuntimeProveInput,
): SingleHopProveSettlement {
  const reject = (oracle: string, reasonCode: string, hint?: string): SingleHopProveSettlement => ({
    kind: 'rejected',
    result: { confirmed: false, oracle, reasonCode, ...(hint !== undefined ? { hint } : {}) },
  })
  if (typeof input?.oracle !== 'string' || input.oracle.trim().length === 0) {
    return reject(String(input?.oracle), 'invalid_args', oracleNotRoutableHint(input?.oracle))
  }
  const oracles = ctx.kernel.terminalOracles
  const v8Family = oracles.listRegisteredV8Families().find(f => f === input.oracle)
  // ORACLE_ROUTES: canonical names / aliases fall back to their route's kernel vulnClass.
  const vulnClass =
    v8Family ??
    resolveKernelVulnClass(
      input.oracle,
      vc => oracles.resolveOracleSpec({ vulnClass: vc }) !== null,
    )
  if (vulnClass === null) {
    return reject(input.oracle, 'oracle_not_routable', oracleNotRoutableHint(input.oracle))
  }
  // Canonical oracle id (never the caller's alias / case / whitespace spelling): every alias of one route
  // reports the route's canonical name, so one evidence set can never surface under two oracle names.
  const oracle =
    v8Family ?? resolveOracleRoute(input.oracle)?.canonical ?? input.oracle.trim().toLowerCase()
  const refs = [...new Set(input.evidenceRefs)]
  if (refs.length === 0 || refs.some(r => !ctx.isRecorded(r))) {
    return reject(oracle, 'evidence_not_in_fact_log')
  }
  const hypothesis = input.hypothesis
  const opId = input.opId ?? null
  const { verdict: res, probeExchangeId } =
    v8Family !== undefined
      ? {
          verdict: ctx.kernel.evaluateTerminalOracle(
            ctx.factLog,
            {
              kind: 'v8_family',
              family: v8Family,
              rawInput: { hypothesis, opId, exchangeIds: refs },
            },
            { runId: ctx.runId, allowedExchangeIds: new Set(refs) },
          ),
          probeExchangeId: null,
        }
      : judgeSingleHopProof(ctx, { oracle: vulnClass, hypothesis, opId, evidenceRefs: refs })
  if (!res.confirmed) {
    // `reasonCode` is the kernel's structured code only (the two-round settlement's candidates); its prose rides `hint`.
    const code = machineCode(
      'kernel_rejected',
      res.evidence?.['rejectedBy'],
      res.modernSaasVerdict?.rejectedBy,
      res.reason,
      res.singleHop?.failureCode,
    )
    return reject(oracle, code, res.reason || undefined)
  }
  return {
    kind: 'confirmed',
    // Relay the kernel's own verdict; canonical receipt id: reordered evidence for the same verdict maps to one id.
    result: {
      confirmed: res.confirmed,
      oracle,
      reasonCode: machineCode('kernel_confirmed', res.reason),
      receiptId: `${ctx.runId}:${[...refs].sort().join('+')}`,
    },
    vulnClass,
    exchangeIds: refs,
    probeExchangeId,
  }
}
