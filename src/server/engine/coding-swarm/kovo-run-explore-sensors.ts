/**
 * The sensor lines of one explore round's output: what the host saw out of band, in a browser, on the planted file and
 * in the lab database. They state observations only; a proof takes a `kovo.probe` script. An unarmed sensor has no line.
 */
import type { ExploreSensorFacts, HostSensorDigest } from '../../core/ports/host-sensor-digest.ts'
import { assertNever } from '../../run-status.ts'

/** How the output names an exchange: its row number (`#2`). */
type ExchangeLabel = (exchangeId: string) => string

const HEAD =
  'sensors (seen by the host when the script ended, before afterEach; an observation, not a proof):'

function oobLinesOf(
  { digest: { oob }, universe, unadmittedOobCallbacks: unadmitted }: ExploreSensorFacts,
  label: ExchangeLabel,
): string[] {
  const others =
    unadmitted > 0
      ? [`oob: ${unadmitted} callback(s) came from a peer the host does not admit as the target`]
      : []
  switch (oob.kind) {
    case 'none':
      return []
    case 'minted_silent': {
      const fork =
        universe === 'fork'
          ? ' (this round ran on a lab fork, whose callbacks the host cannot credit: not evidence of silence)'
          : ''
      return [
        `oob: no credited callback on ${oob.liveCount} live oobCanary mint(s)${fork}`,
        ...others,
      ]
    }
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

function browserExecLinesOf(sensor: HostSensorDigest['browserExec']): string[] {
  switch (sensor.kind) {
    case 'none':
      return []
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
    case 'disclosed':
      return [`fs_sentinel: secret disclosed by ${sensor.exchangeIds.map(label).join(', ')}`]
    default:
      return assertNever(sensor, 'HostSensorDigest.fsSentinel')
  }
}

function dbDiffLinesOf(sensor: HostSensorDigest['dbDiff'], label: ExchangeLabel): string[] {
  switch (sensor.kind) {
    case 'unavailable':
      return []
    case 'no_mutation':
      return ['db_diff: no row changed']
    case 'mutated':
      return [
        `db_diff: another principal's row changed after ${sensor.foreignActorExchangeIds.map(label).join(', ')}`,
      ]
    case 'mutated_unattributed':
      return ["db_diff: rows changed, none attested as another principal's"]
    default:
      return assertNever(sensor, 'HostSensorDigest.dbDiff')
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
    ...dbDiffLinesOf(digest.dbDiff, label),
  ]
  return lines.length > 0 ? [HEAD, ...lines.map(l => `  ${l}`)] : []
}
