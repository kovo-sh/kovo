// The app an `--app-*` option named. The call that got the option can end long before setup's app step (Kovo starts in a background
// job, the model key waits for the user), and the next call is a plain `kovo setup --json`: so setup's state holds it until then.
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
    case 'running_url':
      return { 'app-url': app.url }
    default:
      throw new CliError('Unexpected app option.')
  }
}

/**
 * Pick the app: the one an option named, in this call or an earlier one that ended before the app step, else ask.
 * @param {object} ctx @param {import('./setup-state.mjs').SetupState} state @param {object} flags
 * @param {typeof import('./setup-deps.mjs').setupDeps} deps @param {boolean} interactive
 */
export const pickNamedApp = (ctx, { namedApp }, flags, deps, interactive) =>
  namedApp === undefined
    ? deps.pickApp(ctx, flags, deps, interactive)
    : deps.pickApp({ ...ctx, cwd: namedApp.cwd }, appFlags(namedApp), deps, interactive)
