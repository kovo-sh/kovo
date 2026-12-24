/**
 * The one way a started {@link LabExternalServicesHost} becomes a run's external services: its issuer as the canonical
 * origin, its capture planes, and its sensors. Used by a scan borrowing a booted lab's records (`lab-ext-lease.ts`), a
 * benchmark hand-off (`lab-sensors-handoff.ts`) and a `--seed-manifest` scan (`scripts/lib/cli-lab-seed.ts`).
 */
import { idpIssuanceLedgerPlane } from './ext-oidc-issuance-ledger.ts'
import { KOVO_SENSOR_BPF_SOCKET_PATH } from './lab-ebpf-sensor-collector.ts'
import type { LabExternalEndpoints, LabExternalServicesHost } from './lab-external-host.ts'
import type { LabRunExtServicesBinding } from './lab-run-ext-services.ts'

export function labExtServicesBinding(input: {
  readonly host: LabExternalServicesHost
  readonly endpoints: LabExternalEndpoints
  readonly signal: AbortSignal
  readonly close: () => Promise<void>
}): LabRunExtServicesBinding {
  const { host, endpoints, signal, close } = input
  return {
    endpoints,
    canonical: [{ service: 'oidc', origin: host.oidc.issuer }],
    planeCaptures: {
      smtp: host.smtp,
      http: host.http,
      sensors: host.sensors,
      oidc: idpIssuanceLedgerPlane(host.oidc),
    },
    attachSensors: ({ containers, docker, fsSentinelRoots, attachDbWireJournal }) => {
      attachDbWireJournal(host.sensors)
      return host.attachEbpfSensors({
        containers,
        docker,
        fsSentinelRoots,
        socketPath: KOVO_SENSOR_BPF_SOCKET_PATH,
        signal,
      })
    },
    close,
  }
}
