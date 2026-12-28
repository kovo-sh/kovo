// Setup's one line about an engine that runs without container limits: it works, so nothing else in setup would say it.
import { resolveHome } from './rpc.mjs'
import { startedWithoutLimits } from './runtime/linux-session.mjs'
import { selectedLinuxEngine } from './setup-state.mjs'

const WARNING = Object.freeze({
  code: 'container_limits_off',
  message: "Container memory and CPU limits do not apply: Kovo's Docker engine runs without the systemd user session. " +
    'Containers work, but one can use all memory and CPU. `kovo doctor --json` says how to turn the limits on.',
})

/**
 * Adds the warning while Kovo's own Linux engine is selected and was started without limits. Read when the envelope is
 * written, so an engine this very call started is covered.
 * @param {(status: string, message: string, data?: object, fixes?: object[], warnings?: object[]) => number} emit
 * @param {{ platform: string, homedir: string, env: Record<string, string | undefined> }} ctx
 */
export function withContainerLimitsWarning(emit, ctx) {
  if (ctx.platform !== 'linux') return emit
  return (status, message, data = {}, fixes = [], warnings = []) => {
    const off = startedWithoutLimits(ctx.homedir) && selectedLinuxEngine(resolveHome(ctx)) === 'native'
    return emit(status, message, data, fixes, off ? [...warnings, WARNING] : warnings)
  }
}
