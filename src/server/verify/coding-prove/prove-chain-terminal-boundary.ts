/**
 * Whether a value chain's last answer crossed a boundary between two users (`layer: verify`, pure: host facts only).
 *
 * An anonymous page may hand out a public client key that a signed-in page also requires. The refused decoy then proves
 * that the value is required, and nothing more: no user got anything of another one. So an access-control chain settles
 * only when its terminal answer itself holds
 *   - a canary the host planted as another user, which the request never sent ({@link terminalDataClassOf}); or
 *   - another tenant's data that the request did not name ({@link evaluateBaselineDisclosureInvariant}).
 *
 * The kernel's invariant also credits foreign data of the hops before the terminal. Those hops are public pages here, and a
 * public page that names its own tenant says nothing about the terminal, so none of them is passed as an upstream read.
 */
import { deriveHostTenantAliases } from '../../composite-terminal.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { evaluateBaselineDisclosureInvariant } from '../../kernel/invariants/baseline-disclosure.ts'
import {
  hasEntryBody,
  type HostTranscriptEntry,
} from '../../kernel/receipts/composite-receipt-1.ts'
import {
  clockArmOf,
  legacyClockStrictlyBefore,
  strictlyBeforeByHostOrder,
} from '../../kernel/support/host-order.ts'
import { terminalDataClassOf } from './prove-chain-archetypes.ts'
import type { WireChain } from './prove-chain-types.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'
import { liveTenantOf } from './support/prove-armer-helpers.ts'

const tenantName = (tenant: string | null | undefined): string =>
  (tenant ?? '').trim().toLowerCase()

/** `later` was sent after `earlier` was answered, on the host clock. */
const follows = (later: HostTranscriptEntry, earlier: HostTranscriptEntry): boolean =>
  strictlyBeforeByHostOrder(clockArmOf(earlier), clockArmOf(later), legacyClockStrictlyBefore)

/** The same persona, in the same tenant. */
const isSameSender = (a: HostTranscriptEntry, b: HostTranscriptEntry): boolean =>
  Boolean(a.actorPersona) &&
  a.actorPersona === b.actorPersona &&
  tenantName(a.actorTenant) === tenantName(b.actorTenant)

/** The run's tenant names -> the tenant each stands for: every configured tenant, and the slugs the operator declared. */
function tenantNamesOfRun(core: ProveHostCore): Readonly<Record<string, string>> {
  const personas = [...core.personaMap.values()]
  const tenants = personas.map(p => tenantName(p.tenant)).filter(t => t !== '')
  const labels = Object.fromEntries(personas.flatMap(p => (p.label ? [[p.id, p.label]] : [])))
  return {
    ...Object.fromEntries(tenants.map(t => [t, t])),
    ...deriveHostTenantAliases(labels, null, tenants),
  }
}

/** Whether the terminal answer of `chain`, as `log` recorded it, holds data of another user or tenant (module doc). */
export function isCrossPrincipalTerminal(
  core: ProveHostCore,
  state: RoundState,
  log: HostFactLog,
  { hops }: Pick<WireChain, 'hops'>,
): boolean {
  const terminal = hops.at(-1)!
  if (terminalDataClassOf(state, terminal) === 'sensitive') return true
  const entries = log.toHostSignedTranscript().entries ?? []
  const termEx = entries.find(e => e.exchangeId === terminal.exchangeId)
  if (termEx === undefined) return false
  const tenantAliases = tenantNamesOfRun(core)
  const own = [
    ...hops.map(h => log.getExchange(h.exchangeId)?.actorTenant),
    liveTenantOf(core.personaMap, terminal.actorPersona),
  ]
    .map(tenantName)
    .filter(t => t !== '')
  return evaluateBaselineDisclosureInvariant({
    termEx,
    attackerTenants: new Set(own.map(t => tenantAliases[t] ?? t)),
    // The kernel confirmed the chain first, and it confirms none that ends in a bare handle or an empty stub.
    isStub: false,
    hasBody: hasEntryBody(termEx),
    upstreamEntries: [],
    hasPostMutation: false,
    hasVerifiedMultiHopTermEdge: true,
    tenantAliases,
    // The sender's own-tenant page (`prove-chain-own-baseline.ts`) tells page noise from the other tenant's data.
    recordedReads: { entries, sameCred: isSameSender, follows },
  }).hasForeignTenantData
}
