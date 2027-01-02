/** What the external services of a run can be, and what follows. `LabRunExtServices` keeps the state. */
import { type Result } from '../../core/fx/result.ts'
import {
  type AnyOf,
  events,
  ignore,
  jobOf,
  live,
  liveMachine,
  nothing,
  states,
} from '../../interlock/machine.ts'
import type { LabExternalEndpoints, LabExtCloneScope } from './lab-external-host.ts'
import type { LabExtResolverMap } from './lab-ext-resolver.ts'
import { LabFailure, type NotRemoved } from './lab-machine.ts'
import type { VmForkContainerId } from './lab-proxy-egress-sink.ts'
import type { LabExtCloneHost, LabExtPlaneCapturePort } from './lab-run-ext-services.ts'
import type { LabRunSensorReport, LabRunSensors } from './lab-runner-sensors.ts'
import type { LabSqliteStatementLog } from './lab-sqlite-statement-log.ts'

/** What one binding holds open for its run. */
export interface BoundServices {
  readonly host: LabExtCloneHost
  readonly endpoints: LabExternalEndpoints
  readonly resolver: LabExtResolverMap
  readonly planeCaptures: LabExtPlaneCapturePort
  readonly sensors: Promise<LabRunSensors | null>
  readonly sqliteStatementLog: () => LabSqliteStatementLog | null
  readonly clones: Map<VmForkContainerId, LabExtCloneScope>
  /** Closes all that is still open, whatever fails; called again, only what was left. */
  readonly close: () => Promise<Result<SensorEnd, NotRemoved>>
}
/** What the sensors of a binding said last. `none`: they never attached. */
export type SensorEnd =
  | { readonly kind: 'none' }
  | { readonly kind: 'reported'; readonly report: LabRunSensorReport }

export const Services = states('runtime.lab.lab-ext-services.Services', {
  Unbound: {},
  Bound: { services: live<BoundServices>('close') },
  Closing: { services: live<BoundServices>('close') },
  /** Something did not close. It is still the run's, and the next release tries again. */
  Left: { services: live<BoundServices>('close'), failure: live<NotRemoved>('kind') },
  /** All is closed, and nobody has read the last report of the sensors. */
  Closed: { report: live<LabRunSensorReport>('ebpf') },
})
export type Services = AnyOf<typeof Services>
type Closing = Extract<Services, { kind: 'Closing' }>

export const On = events('runtime.lab.lab-ext-services.On', {
  Bind: { services: live<BoundServices>('close') },
  Close: {},
  /** The report was read, or nobody will. */
  Read: {},
})

export const No = {
  Bound: 'already has external services bound',
  Closing: 'has external services that are still being closed',
  Left: 'has external services that could not be closed',
} as const
type No = (typeof No)[keyof typeof No]

const closing = jobOf<Closing, Services, object>()({
  run: (_, { services }) => services.close(),
  done: (_, end) =>
    end.kind === 'none' ? Services.Unbound() : Services.Closed({ report: end.report }),
  failed: ({ services }, failure) => Services.Left({ services, failure }),
  crashed: ({ services }, error) =>
    Services.Left({ services, failure: LabFailure.NotRemoved({ error }) }),
})

const bind = (_: Services, { services }: { readonly services: BoundServices }) =>
  Services.Bound({ services })
const close = ({ services }: { readonly services: BoundServices }) => Services.Closing({ services })

export const services = liveMachine<typeof Services, typeof On, No, object>(Services, On, {
  Unbound: { work: nothing, on: { Bind: bind, Close: ignore, Read: ignore } },
  Bound: { work: nothing, on: { Bind: No.Bound, Close: close, Read: ignore } },
  Closing: { work: closing, on: { Bind: No.Closing, Close: ignore, Read: ignore } },
  Left: { work: nothing, on: { Bind: No.Left, Close: close, Read: ignore } },
  Closed: {
    work: nothing,
    on: { Bind: bind, Close: ignore, Read: () => Services.Unbound() },
  },
})
