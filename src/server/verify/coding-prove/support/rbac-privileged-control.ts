/**
 * The round's privileged control arm (`layer: verify`; pure selection over recorded exchanges, no sends): the bound slot, else
 * the latest exchange the kernel's own K3 verifier admits, and the raw facts of a `control` / `probe` pair whose personas are
 * swapped. The untouched kernel re-verifies the chosen control under its premise's required role.
 */
import { oracleFactId } from '../../../kernel/fact-graph/oracle-fact-adapter.ts'
import { sealFactTranscript } from '../../../kernel/oracles/tenancy-location-id.ts'
import { sealedBefore } from '../../../kernel/oracles/tenancy-secondary-fk.ts'
import { buildOracleFactGraph } from '../../../kernel/oracles/tenancy-visibility.ts'
import { buildCapabilityLattice } from '../../../kernel/support/capability-lattice.ts'
import { verifyPrivilegedControl } from '../../../kernel/support/rbac-priv-control.ts'
import { normStr } from '../../../kernel/support/tenant-identity.ts'
import { toRbacExchange } from '../prove-exchange-views.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { proveOperationKeyOf } from './prove-exchange-custody-leaves.ts'
import { norm } from '../../inline/live-tenancy-baseline-helpers.ts'

/** A `control` arm the round's own persona order shows is no privileged control of the probe (the arms are swapped). */
export interface MisorderedControl<E> {
  readonly control: E
  readonly fault: 'same_persona' | 'outranked_by_probe'
}

type Outranks = (persona: string, than: string, tenant: string | null) => boolean

/**
 * Why `control` cannot be the probe's privileged control: the probe's own persona sent it, or the order ranks the probe
 * above it. An order that ranks neither side is no fault: the broker may still mint the pair and the kernel judges it.
 */
function controlFaultOf(
  control: RecordedProveExchange,
  probe: RecordedProveExchange,
  outranks: Outranks,
): MisorderedControl<never>['fault'] | null {
  if (norm(control.actorPersona) === norm(probe.actorPersona)) return 'same_persona'
  return outranks(probe.actorPersona, control.actorPersona, probe.actorTenant)
    ? 'outranked_by_probe'
    : null
}

/**
 * The round's first `control` arm when every one is misordered and no `privilegedControl` slot is bound, else `null`.
 * Tenant-wide only: a `resource_scoped_rbac` control is an equal-rank peer and never reads this order.
 */
export function misorderedControlOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  probe: E,
  outranks: Outranks,
): MisorderedControl<E> | null {
  if (exchanges.some(e => e.roleTag === 'privilegedControl')) return null
  const faults = exchanges
    .filter(e => e.roleTag === 'control')
    .map(control => ({ control, fault: controlFaultOf(control, probe, outranks) }))
  const [first] = faults
  if (!first || first.fault === null || faults.some(f => f.fault === null)) return null
  return { control: first.control, fault: first.fault }
}

/** The misordered `control` arm as raw round facts plus the arm order that settles it (advisory text only). */
export function misorderedControlHint(
  m: MisorderedControl<RecordedProveExchange>,
  probe: RecordedProveExchange,
): string {
  const why =
    m.fault === 'same_persona'
      ? 'control and probe were sent by the same persona'
      : "the recorded role order ranks the probe's persona above the control's (the arms are inverted)"
  return (
    `control_fault=${m.fault} control=${m.control.actorPersona}@${m.control.exchangeId} ` +
    `probe=${probe.actorPersona}@${probe.exchangeId}: ${why}; send control as the higher-role same-tenant persona ` +
    'and probe as the lower-role persona, both on the same operation, control first'
  )
}

/**
 * The privileged control: the bound `privilegedControl` slot (it always wins over a `control` tag, wherever either
 * sits), else the first `control` slot that is not misordered ({@link misorderedControlOf}), else the LATEST other exchange of the round the kernel's own K3 verifier
 * ({@link verifyPrivilegedControl}) admits over the round's sealed fact graph: a distinct same-tenant principal the
 * declared role order ranks above the probe's (`outranks`), on the probe's own protocol operation and path (never an
 * outranking persona's unrelated setup call), sealed strictly before the probe (and the tagged `beforeRead`), not
 * refuted by the pre-probe capability lattice, and committed: a host-ok `2xx`, or a same-origin `302` / `303` PRG whose
 * fresh control canary the `beforeRead` serves. No host status range picks it. None admitted = no inferred control
 * (`missing_privileged_control`, resuppliable); the kernel re-verifies the chosen one under its premise's required role.
 */
export function selectPrivilegedControl<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  probe: E,
  outranks: Outranks,
): E | undefined {
  const slot =
    exchanges.find(e => e.roleTag === 'privilegedControl') ??
    exchanges.find(e => e.roleTag === 'control' && controlFaultOf(e, probe, outranks) === null)
  if (slot) return slot
  const kernelOf = new Map(exchanges.map(e => [e.exchangeId, toRbacExchange(e)] as const))
  const graph = buildOracleFactGraph([...kernelOf.values()])
  const probeK = kernelOf.get(probe.exchangeId)
  const pf = probeK && graph.exchangesById.get(oracleFactId(probeK))
  // An integrity-failed or unsequenced round seals no control (the kernel refuses its transcript as a whole).
  if (!graph.integrity.ok || !probeK || !pf) return undefined
  const view = sealFactTranscript(graph.exchanges)
  const beforeRead = exchanges.find(e => e.roleTag === 'beforeRead')
  const operation = proveOperationKeyOf(probe)
  const scope = {
    view,
    graph,
    // The pre-probe prefix of the seq-sorted graph, the lattice the kernel's own role order reads.
    lattice: buildCapabilityLattice(graph.exchanges.slice(0, graph.exchanges.indexOf(pf))),
    pf,
    probe: probeK,
    tenant: normStr(probe.actorTenant),
    // Inferred controls are same-tenant same-target arms only: a peer analog or disposable twin is a tagged slot.
    allowPeerOrgDelete: false,
    allowTwin: false,
    peerAnalog: () => false,
    disposableTwin: () => null,
    targetHint: null,
    windowBefore: beforeRead && kernelOf.get(beforeRead.exchangeId),
    beforeRead: beforeRead && kernelOf.get(beforeRead.exchangeId),
    before: (a: string, b: string) => sealedBefore(view, a, b),
  }
  return exchanges.findLast(e => {
    const priv = kernelOf.get(e.exchangeId)
    return (
      e.exchangeId !== probe.exchangeId &&
      verifyPrivilegedControl({
        ...scope,
        priv,
        atLeast: () => outranks(e.actorPersona, probe.actorPersona, probe.actorTenant),
        sameTarget: () => e.path === probe.path && proveOperationKeyOf(e) === operation,
      }).kind === 'ok'
    )
  })
}
