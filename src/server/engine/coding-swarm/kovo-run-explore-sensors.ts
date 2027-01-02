/**
 * The sensor lines of one explore round's output: what the host saw out of band, in a browser, and on the planted
 * file. They state observations only; a proof takes a `kovo.probe` script. An unarmed sensor has no line, and neither has
 * the database: an explore round brackets no write. A landed callback is also a wire anomaly of the run's surface.
 */
import type {
  ExploreOobCredit,
  ExploreSensorFacts,
  HostSensorDigest,
} from '../../core/ports/host-sensor-digest.ts'
import { assertNever } from '../../run-status.ts'
import type { WireAnomalyOrigin } from './seam-surface-anomaly.ts'
import type { UnboundAnomaly } from './seam-surface-helpers.ts'

/** How the output names an exchange: its row number (`#2`). */
type ExchangeLabel = (exchangeId: string) => string

const HEAD =
  'sensors (seen by the host when the script ended, before afterEach; an observation, not a proof):'

/** Why the silence of the round's callbacks says nothing (`''`: the host would have credited one). */
function silenceCaveatOf(credit: ExploreOobCredit): string {
  if (credit.kind === 'credited') return ''
  switch (credit.reason) {
    case 'fork_no_egress_sink':
      return ' (this fork has no host egress sink: not evidence of silence)'
    case 'lab_relay_absent':
      return ' (lab relay absent: not evidence of silence)'
    default:
      return assertNever(credit.reason, 'ExploreOobCredit.reason')
  }
}

function oobLinesOf(
  { digest: { oob }, oobCredit, unadmittedOobCallbacks: unadmitted }: ExploreSensorFacts,
  label: ExchangeLabel,
): string[] {
  const others =
    unadmitted > 0
      ? [`oob: ${unadmitted} callback(s) came from a peer the host does not admit as the target`]
      : []
  switch (oob.kind) {
    case 'none':
      return []
    case 'minted_silent':
      return [
        `oob: no credited callback on ${oob.liveCount} live oobCanary mint(s)${silenceCaveatOf(oobCredit)}`,
        ...others,
      ]
    case 'landed':
      return [
        ...oob.hits.map(h => `oob: callback landed for ${label(h.exchangeId)} (${h.tier})`),
        ...others,
      ]
    case 'landed_unattributed':
      return ['oob: a callback landed, but not exactly one exchange carried its token', ...others]
    default:
      return assertNever(oob, 'HostSensorDigest.oob')
  }
}

/**
 * The callbacks that landed in one explore round, as the run's surface keeps them (`RunSurfaceAdapter.foldCallbacks`): one
 * per exchange that carried a called-back token, and one citing no exchange when the host could tie them to none.
 */
export function oobCallbackAnomaliesOf(
  sensors: ExploreSensorFacts | undefined,
  round: Omit<Extract<WireAnomalyOrigin, { readonly kind: 'round' }>, 'kind'>,
): readonly UnboundAnomaly[] {
  if (sensors === undefined) return []
  const { digest, universe } = sensors
  const { oob } = digest
  const callback = (exchangeIds: readonly string[], tier: string): UnboundAnomaly => ({
    ...{ kind: 'oob_callback', exchangeIds, origin: { kind: 'round', ...round } },
    detail: `callback landed tier=${tier} universe=${universe}`,
  })
  switch (oob.kind) {
    case 'none':
    case 'minted_silent':
      return []
    case 'landed':
      return oob.hits.map(h => callback([h.exchangeId], h.tier))
    case 'landed_unattributed':
      return [callback([], 'unattributed')]
    default:
      return assertNever(oob, 'HostSensorDigest.oob')
  }
}

function browserExecLinesOf(sensor: HostSensorDigest['browserExec']): string[] {
  switch (sensor.kind) {
    case 'none':
      return []
    case 'unobserved':
      return [
        'browser_exec: the host read no page armed with the minted nonce (not evidence of silence)',
      ]
    case 'minted_silent':
      return ['browser_exec: no page executed the minted nonce']
    case 'fired':
      return [`browser_exec: the minted nonce executed in ${sensor.navigationIds.join(', ')}`]
    default:
      return assertNever(sensor, 'HostSensorDigest.browserExec')
  }
}

function fsSentinelLinesOf(sensor: HostSensorDigest['fsSentinel'], label: ExchangeLabel): string[] {
  switch (sensor.kind) {
    case 'none':
      return []
    case 'planted':
      return ['fs_sentinel: planted; no response disclosed its secret']
    case 'landed':
      return [`fs_sentinel: ${sensor.entries} dropped entry(s) carry the write nonce`]
    case 'unexpected_entry':
      return [
        `fs_sentinel: ${sensor.entries} entry(s) in the drop directory, none carrying the write nonce`,
      ]
    case 'disclosed':
      return [`fs_sentinel: secret disclosed by ${sensor.exchangeIds.map(label).join(', ')}`]
    default:
      return assertNever(sensor, 'HostSensorDigest.fsSentinel')
  }
}

/** The `sensors` block of an explore table (`[]`: the script armed no sensor). */
export function renderExploreSensors(
  sensors: ExploreSensorFacts | undefined,
  label: ExchangeLabel,
): readonly string[] {
  if (sensors === undefined) return []
  const { digest } = sensors
  const lines = [
    ...oobLinesOf(sensors, label),
    ...browserExecLinesOf(digest.browserExec),
    ...fsSentinelLinesOf(digest.fsSentinel, label),
  ]
  return lines.length > 0 ? [HEAD, ...lines.map(l => `  ${l}`)] : []
}
