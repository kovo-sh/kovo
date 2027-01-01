/**
 * How the engine sends for a run, over the run's real grant: the seam's send lanes (`createSeamSend`) on the real egress context
 * (`real-egress-context.ts`), its proof lane with the run's fact log as evidence, and the prove host on top of them. Every request
 * goes through the run's broker and is recorded in its fact log and its store.
 */
import { createRoleWitnessPort } from '../../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { createSeamSend } from '../../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createV9BrokerTransport } from '../../src/server/engine/live-egress.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './prove-host-test-ports.ts'
import { realEgressContext } from './real-egress-context.ts'
import type { RealGrant } from './real-grant.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './seam-test-factory.ts'

/** What the seam tells of each hop: its route and the parameter names it carried. */
type Observe = Parameters<typeof createSeamSend>[2]
type Egress = ReturnType<typeof realEgressContext>

/** The send lanes of the run's seam, for every account of the run. */
export function realSeamSend(
  of: RealGrant,
  observe: Observe = () => {},
  egress: Egress = realEgressContext(of),
) {
  const transport = createV9BrokerTransport(egress)
  const seam = createTestExecutionSeam({
    storage: of.stored.store,
    swarmRuntime: { factLog: egress.factLog, persistSwarmLead: () => {} },
    v9Transport: transport,
  })
  const state = createTestSeamBridgeState(of.run.id, seam)
  const sends = createSeamSend(state, new Set(of.personas.keys()), observe, transport)
  return {
    ...{ ...sends, state, egress, transport },
    recording: bindRecordedEvidence(egress.factLog, sends.proveSend),
  }
}

/** The prove host of the run on its target: a proof script's requests go out on the seam's proof lane. */
export function realProveHost(
  of: RealGrant,
  ports: Partial<Pick<CodingProveHostOptions, 'kernelSnapshots' | 'getRoleDenialWitnesses'>> = {},
  egress: Egress = realEgressContext(of),
) {
  const { recording, state } = realSeamSend(of, undefined, egress)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    getRoleDenialWitnesses: createRoleWitnessPort(egress.liveRoleDenial.ledger),
    ...ports,
    ...{ runId: of.run.id, targetOrigin: of.run.candidates[0]!.origin, send: recording.send },
    personas: [...of.personas.values()].map(({ handle, tenantRef, roleLabel }) => ({
      ...{ id: handle, tenant: tenantRef ?? null, role: roleLabel },
      ...{ authenticated: true, routingHeaders: {} },
    })),
    onCounter: state.bump,
  })
  return { host, counters: state.counters }
}
