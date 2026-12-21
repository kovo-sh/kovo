// The default `data` of `kovo setup --json` and `kovo status --json`: what the agent needs next, each fact once.
// `--full` keeps the complete records (`statusData` plus every step's `details`). The envelope's `message` already
// says why setup stopped and `remediation` already lists the fixes, so the slim `next` repeats neither.

/**
 * Keys only `--full` returns: the per-step records and their details (preflight facts and checks, the runtime
 * selection, the recorded sign-in failure whose sentence the message already carries).
 */
const FULL_ONLY = Object.freeze(['steps', 'startedAt', 'signInFailure', 'signIn', 'runtime', 'facts', 'checks'])

/**
 * @typedef {{ kind: string, step?: string, command?: string }} SlimNext the next step: what kind of wait it is, which
 *   step, and the exact command (its reason is the envelope `message`, its fixes the envelope `remediation`)
 */

/** @param {unknown} v @returns {v is Record<string, unknown>} */
const isObj = v => typeof v === 'object' && v !== null && !Array.isArray(v)

/** @param {Record<string, unknown>} next @returns {SlimNext} */
function slimNext(next) {
  const kind = String(next.kind)
  return {
    kind,
    ...(typeof next.step === 'string' ? { step: next.step } : {}),
    ...(typeof next.command === 'string' ? { command: next.command } : {}),
  }
}

/**
 * The sentence a runtime step that reused an earlier sandbox recorded (`details.notice`): the agent tells the user.
 * @param {unknown} steps the `statusData` step records @returns {string | null}
 */
function runtimeNotice(steps) {
  if (!Array.isArray(steps)) return null
  const runtime = steps.find(rec => isObj(rec) && rec.step === 'runtime')
  const notice = isObj(runtime) && isObj(runtime.details) ? runtime.details.notice : undefined
  return typeof notice === 'string' ? notice : null
}

/**
 * Project a full setup/status `data` onto the slim one: `next` {kind, step, command}, `done`, `pending`, `skipped`,
 * `complete`, and the step-specific essentials (sign-in URL, `remote`, `job`, `candidates`, `dashboardUrl`, ...).
 * @param {Record<string, unknown>} data @returns {Record<string, unknown>}
 */
export function slimSetupData(data) {
  const slim = Object.fromEntries(Object.entries(data).filter(([key]) => !FULL_ONLY.includes(key)))
  if (isObj(data.next)) slim.next = slimNext(data.next)
  const notice = runtimeNotice(data.steps)
  if (notice !== null) slim.runtimeNotice = notice
  return slim
}
