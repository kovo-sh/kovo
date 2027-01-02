// The app an `--app-*` option named. The call that got the option can end long before setup's app step (Kovo starts in a background
// job, the model key waits for the user), and the next call is a plain `kovo setup --json`: so setup's state holds it until then.
import { HAD_ADDRESS } from './setup-state.mjs'
import { CliError } from './util.mjs'

/**
 * The option that names `app` (`explicitApp`).
 * @param {import('./setup-state.mjs').NamedApp} app
 */
function appFlags(app) {
  switch (app.kind) {
    case 'current':
      return { 'app-current': true }
    case 'folder':
      return { 'app-folder': app.path }
    case 'github':
      return { 'app-github': app.url }
    default:
      throw new CliError('Unexpected app option.')
  }
}

/**
 * Pick the app: the one an option named, in this call or an earlier one that ended before the app step, else ask. It says why, when
 * an older Kovo had taken an address.
 * @param {object} ctx @param {import('./setup-state.mjs').SetupState} state @param {object} flags
 * @param {typeof import('./setup-deps.mjs').setupDeps} deps @param {boolean} interactive
 */
export async function pickNamedApp(ctx, { namedApp, hadAddress }, flags, deps, interactive) {
  // The menu in a terminal comes before the answer.
  if (hadAddress && interactive && namedApp === undefined) ctx.err(HAD_ADDRESS)
  const picked = await (namedApp === undefined
    ? deps.pickApp(ctx, flags, deps, interactive)
    : deps.pickApp({ ...ctx, cwd: namedApp.cwd }, appFlags(namedApp), deps, interactive))
  return hadAddress && picked.kind === 'needs_human' ? { ...picked, reason: `${HAD_ADDRESS} ${picked.reason}` } : picked
}
