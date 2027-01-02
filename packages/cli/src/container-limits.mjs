// The container limits every scan worker runs with (`workerContainerCreateArgs` on the server): what an engine reports about
// them, which cgroup controller each one needs, and the plain words for an engine that cannot apply them.

/**
 * @typedef {'cpu' | 'memory' | 'pids'} LimitController the cgroup controller behind `--cpus`, `--memory`, `--pids-limit`
 * @typedef {{ kind: 'on' } | { kind: 'off', off: LimitController[] } | { kind: 'unreported' }} EngineLimits `unreported`: the
 *   engine's answer does not have these fields
 */

/** @type {Readonly<Record<LimitController, string>>} */
const LIMIT_NAMES = Object.freeze({ cpu: 'CPU', memory: 'memory', pids: 'number of processes' })

/** @type {readonly LimitController[]} */
export const LIMIT_CONTROLLERS = Object.freeze(/** @type {LimitController[]} */ (Object.keys(LIMIT_NAMES)))

/**
 * A Go template (`docker info --format`) of what the engine reports about these limits, read by {@link readLimits}. The version is
 * there because some docker clients answer for an engine that is off, with every limit `false` (`runtime/docker-answer.mjs`).
 */
export const LIMITS_TEMPLATE =
  '{"version":{{json .ServerVersion}},"cpu":{{json .CPUCfsQuota}},"memory":{{json .MemoryLimit}},"pids":{{json .PidsLimit}}}'

/** @param {unknown} reported the parsed {@link LIMITS_TEMPLATE} answer @returns {EngineLimits} */
export function readLimits(reported) {
  const facts = /** @type {Record<string, unknown> | null | undefined} */ (reported)
  if (facts?.version === '' || LIMIT_CONTROLLERS.some(name => typeof facts?.[name] !== 'boolean')) return { kind: 'unreported' }
  const off = LIMIT_CONTROLLERS.filter(name => facts?.[name] === false)
  return off.length === 0 ? { kind: 'on' } : { kind: 'off', off }
}

/**
 * What the engine reports now. `unreported` also when it does not answer.
 * @param {(args: string[]) => Promise<{ code: number, stdout: string }>} docker runs one docker command on that engine
 * @returns {Promise<EngineLimits>}
 */
export async function askEngineLimits(docker) {
  const info = await docker(['info', '--format', LIMITS_TEMPLATE])
  if (info.code !== 0) return { kind: 'unreported' }
  try {
    return readLimits(JSON.parse(info.stdout))
  } catch (error) {
    if (error instanceof SyntaxError) return { kind: 'unreported' }
    throw error
  }
}

/** "CPU, memory" @param {readonly LimitController[]} controllers */
export const limitNames = controllers => controllers.map(name => LIMIT_NAMES[name]).join(', ')

/** The message of a computer where Kovo can do nothing more about it. @param {string} why a sentence without its full stop */
export const cannotScan = why => `Scans cannot run on this computer as it is: ${why}.`
