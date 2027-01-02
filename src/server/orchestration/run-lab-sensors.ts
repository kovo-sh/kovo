/**
 * DJBLH W0-C: a live run's lab-scoped P6A physical sensor custody and its per-run fact-log signing key.
 *
 * - Every live run mints ONE fresh 256-bit host signing key (`signingKey`). The run's ONE `HostFactLog`
 *   (`live-adapters.ts`) signs every exchange with it, and the run's sensor envelope is sealed and verified under it.
 * - Lab / attach runs whose LabRunner bound the run's ext host (`LabRunner.bindExternalServices`) get a `bound`
 *   binding: the prove host's host-held run secrets are watched by the lab's physical sensor journal
 *   (`watchSecret`, counted as `lab.physical_sensor.secrets_watched`), and at run end the journal's digest-only
 *   envelope of every sensor kind (`envelopeFor(kind)`: that kind's own status, so one kind's truncation never poisons
 *   another) is sealed under the run key and admitted through `HostFactLog.admitSensorEnvelope` (HMAC, shared order
 *   epoch, strictly monotonic host order), counted once per run end as `coding_prove.p6a.envelope_admitted` (every
 *   kind admitted) or `_rejected` (the first rejecting kind's code).
 * - A lab / attach run with no ext host bound is `unbound_lab`; a remote non-lab target is `unavailable_non_lab`.
 *   Neither fabricates a sensor observation: nothing is watched and nothing is admitted.
 *
 * Telemetry only: no admission result is a verdict input (the kernel and the prove host's plane reads are untouched).
 */
import { randomBytes } from 'node:crypto'
import { signSensorFactEnvelope } from '../core/ports/kernel-host-ports.ts'
import type { LiveRunGraph } from '../engine/live-bootstrap.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { LabRunner } from '../lab-runner.ts'
import type { LabExtPlaneCapturePort } from '../runtime/lab/lab-run-ext-services.ts'
import {
  LAB_PHYSICAL_SENSOR_KINDS,
  type LabPhysicalSensorKind,
} from '../runtime/lab/physical-sensor-envelope.ts'
import { isAttachableOrigin } from '../runtime/lab/target-log-reader.ts'
import type { ProvePlaneCapturePort } from '../verify/coding-prove/prove-host-ports.ts'

/** The run's lab physical sensor binding: bound to its lab ext host, an unbound lab, or a remote non-lab target. */
export type LabSensorBinding =
  | {
      readonly kind: 'bound'
      readonly secretsWatched: number
      readonly dispose: () => Promise<void>
    }
  | { readonly kind: 'unbound_lab'; readonly reason: 'no_ext_services_bound' }
  | { readonly kind: 'unavailable_non_lab' }

/** The run's sensor custody: its signing key, sensor binding, prove-host capture planes and end-of-run admission. */
export interface RunLabSensors {
  /** Fresh per-run 256-bit host signing key (hex): the run's ONE fact log signs with it. */
  readonly signingKey: string
  readonly binding: LabSensorBinding
  /** The capture planes the prove host reads (`seam.v9PlaneCaptures`); a bound port watches secrets on the journal. */
  readonly planeCaptures: ProvePlaneCapturePort
  /** Seal every sensor kind's own envelope under `signingKey` and admit each into the run's fact log (telemetry only). */
  admit(factLog: Pick<HostFactLog, 'admitSensorEnvelope'>): void
}

/** Where a run probes: the lab its LabRunner booted / adopted, else its primary origin. */
export interface RunLabSensorScope {
  readonly runId: string
  readonly labBooted: boolean
  readonly primaryOrigin: string
}

type SensorGraph = Pick<LiveRunGraph, 'trace' | 'storage' | 'scope'>

// kovo-cap: physical:RUN_SIGNING_KEY_BYTES — a 256-bit HMAC-SHA256 host signing key.
const RUN_SIGNING_KEY_BYTES = 32

/** Bind the run's lab sensors (lab / attach scope + a bound ext host only) and mint its fact-log signing key. */
export function bindRunLabSensors(
  graph: SensorGraph,
  labRunner: Pick<LabRunner, 'extPlaneCapturesFor'> | undefined,
  scope: RunLabSensorScope,
): RunLabSensors {
  const signingKey = randomBytes(RUN_SIGNING_KEY_BYTES).toString('hex')
  const event = (kind: string, message: string, detail: Record<string, unknown>): void => {
    graph.storage.event(scope.runId, kind, message, detail)
  }
  const planesOf = (forkId: string | null): ProvePlaneCapturePort => {
    if (labRunner === undefined) return { kind: 'unavailable', reason: 'run_no_lab_runner' }
    const planes = labRunner.extPlaneCapturesFor(scope.runId, forkId)
    return planes.kind === 'bound' ? planes : { kind: 'unavailable', reason: planes.reason }
  }
  const captures = planesOf(null)
  const labScoped = scope.labBooted || isAttachableOrigin(scope.primaryOrigin)
  if (captures.kind !== 'bound') {
    const binding: LabSensorBinding = labScoped
      ? { kind: 'unbound_lab', reason: 'no_ext_services_bound' }
      : { kind: 'unavailable_non_lab' }
    graph.trace.count(`lab.physical_sensor.${binding.kind}`)
    event('lab.physical_sensor.binding', 'Lab physical sensors not bound for this run.', {
      binding: binding.kind,
    })
    return {
      signingKey,
      binding,
      planeCaptures: captures,
      admit: () => undefined,
    }
  }
  const raw = captures.port
  let watched = 0
  let disposed = false
  const sensors: LabExtPlaneCapturePort['sensors'] = {
    envelopeFor: kind => raw.sensors.envelopeFor(kind),
    envelopeSince: (kind, from) => raw.sensors.envelopeSince(kind, from),
    status: scope => raw.sensors.status(scope),
    telemetry: () => raw.sensors.telemetry(),
    watchSecret: secret => {
      if (disposed)
        throw new Error(`lab physical sensors of run ${scope.runId} are disposed; no new watch`)
      const digest = raw.sensors.watchSecret(secret)
      watched += 1
      graph.trace.count('lab.physical_sensor.secrets_watched')
      return digest
    },
  }
  const binding: LabSensorBinding = {
    kind: 'bound',
    get secretsWatched() {
      return watched
    },
    dispose: async () => {
      if (disposed) return
      disposed = true
      event('lab.physical_sensor.disposed', 'Lab physical sensor binding disposed.', {
        secretsWatched: watched,
      })
    },
  }
  graph.scope.defer('lab.physical_sensor', binding.dispose)
  graph.trace.count('lab.physical_sensor.bound')
  event('lab.physical_sensor.binding', 'Lab physical sensors bound for this run.', {
    binding: 'bound',
  })
  return {
    signingKey,
    binding,
    planeCaptures: {
      kind: 'bound',
      port: {
        smtp: raw.smtp,
        http: raw.http,
        sensors,
        oidc: raw.oidc,
        execObserver: raw.execObserver,
      },
      ofClone: planesOf,
    },
    admit: factLog => {
      const sensorsAdmitted: { sensor: LabPhysicalSensorKind; status: string; records: number }[] =
        []
      const trusts = new Set<string>()
      for (const sensor of LAB_PHYSICAL_SENSOR_KINDS) {
        const read = factLog.admitSensorEnvelope(
          signSensorFactEnvelope(raw.sensors.envelopeFor(sensor), signingKey),
        )
        if (read.kind === 'rejected') {
          graph.trace.count('coding_prove.p6a.envelope_rejected')
          event(
            'coding_prove.p6a.envelope_rejected',
            'Lab sensor envelope rejected by the run fact log.',
            { code: read.code },
          )
          return
        }
        const { status, records } = read.envelope
        trusts.add(read.trust)
        sensorsAdmitted.push({ sensor, status, records: records.length })
      }
      graph.trace.count('coding_prove.p6a.envelope_admitted')
      event(
        'coding_prove.p6a.envelope_admitted',
        'Lab sensor envelopes admitted into the run fact log (one per sensor kind).',
        {
          trust: [...trusts].join(','),
          sensors: sensorsAdmitted,
          records: sensorsAdmitted.reduce((n, s) => n + s.records, 0),
          secretsWatched: watched,
        },
      )
    },
  }
}
