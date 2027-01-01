/**
 * Shared Rung-1 harness of the exported-artifact loopback suites: the REAL `CodingProveHost` -> `createSeamSend` ->
 * `RequestBroker` persona injection -> live egress (`createV9BrokerTransport`: `HostFactLog`) over a 127.0.0.1 app, in a
 * run with its real grant and store. Only the loopback target is a fake.
 */
import { after, type TestContext } from 'node:test'
import type { CodingProveHostOptions } from '../../src/server/verify/coding-prove/prove-host.ts'
import { NO_ROLE_DENIAL_WITNESSES } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { realEgressContext } from './real-egress-context.ts'
import { realGrant } from './real-grant.ts'
import { realProveHost } from './real-seam-send.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'

/**
 * The real prove stack (broker -> live egress -> fact log -> prove host) over one origin: one bearer persona per
 * `tenantOf` key (its handle and host persona id), each of its tenant. `ports` binds a tap the round's kernel feeds;
 * `brokerOptions` gives the run a real broker of its own with these settings (its circuit thresholds and backoff).
 */
export function exportedArtifactLiveHost<Who extends string>(
  origin: string,
  tenantOf: Readonly<Record<Who, string>>,
  secretOf: Readonly<Record<Who, string>>,
  ports: Partial<Pick<CodingProveHostOptions, 'kernelSnapshots'>> = {},
  brokerOptions?: ConstructorParameters<typeof SealedRunBroker>[0],
) {
  const run = realGrant(
    { after: after as TestContext['after'] },
    {
      ...{ origins: [origin], maxRpsPerOrigin: 1000 },
      personas: (Object.keys(tenantOf) as Who[]).map(who => ({
        ...{ handle: who, roleLabel: 'member', tenantRef: tenantOf[who] },
        ...{ authKind: 'bearer', secret: secretOf[who] },
      })),
    },
  )
  const broker =
    brokerOptions === undefined
      ? run.broker
      : new SealedRunBroker({ storage: run.stored.store, ...brokerOptions })
  const egress = { ...realEgressContext(run), host: { ...run.graph, broker } }
  const live = realProveHost(
    run,
    { getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES, ...ports },
    egress,
  )
  return { ...live, close: () => broker.closeTransport() }
}
