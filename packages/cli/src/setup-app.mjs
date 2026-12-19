// `kovo setup` app helpers beside the step machine: a running-URL app is checked from this computer and registered
// as a project, and an app flag given after the app step passed is refused instead of being ignored.
import { randomUUID } from 'node:crypto'
import { resolve } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { httpRequest } from './http.mjs'
import { rpcCall } from './rpc.mjs'
import { CliError } from './util.mjs'

const PROBE_TIMEOUT_MS = 10_000

/**
 * One GET to the running app from this computer. Any HTTP answer (even 401 or 500) proves something listens there.
 * @param {{ request?: typeof httpRequest }} ctx @param {string} origin
 * @returns {Promise<{ kind: 'reachable', status: number } | { kind: 'unreachable', reason: string }>}
 */
export async function probeRunningApp(ctx, origin) {
  const request = ctx.request ?? httpRequest
  try {
    const res = await request(origin, { method: 'GET', headers: { accept: 'text/html,*/*' }, timeoutMs: PROBE_TIMEOUT_MS })
    return { kind: 'reachable', status: res.status }
  } catch (error) {
    return { kind: 'unreachable', reason: redactText(error?.message ?? error, { max: 300 }) }
  }
}

/**
 * Register the running app as a project seeded with its origin (the same project shape `kovo scan --origin` creates),
 * so the dashboard opens on it instead of an empty workspace.
 * @param {object} ctx @param {object} conn local stack connection @param {string} origin
 * @returns {Promise<{ kind: 'registered', projectId: string } | { kind: 'failed', reason: string }>}
 */
export async function registerRunningApp(ctx, conn, origin) {
  try {
    const name = `App · ${new URL(origin).host}`.slice(0, 160)
    const project = await rpcCall(ctx, conn, 'createProject', {
      requestId: randomUUID(),
      name,
      seeds: [origin],
      environment: 'public',
    })
    if (typeof project?.id !== 'string' || project.id === '')
      return { kind: 'failed', reason: 'The Kovo server returned no project id.' }
    return { kind: 'registered', projectId: project.id }
  } catch (error) {
    return { kind: 'failed', reason: `The Kovo server refused the app project: ${redactText(error?.message ?? error, { max: 300 })}` }
  }
}

/** @typedef {import('./setup-state.mjs').SetupApp} SetupApp */
/**
 * @typedef {{ kind: 'current' } | { kind: 'folder', path: string } | { kind: 'github', url: string }
 *   | { kind: 'running_url', url: string }} AppChoice an explicit `--app-*` flag
 */

/** @param {SetupApp} app */
const describeApp = app => (app.kind === 'url' ? app.url : app.kind === 'github' ? app.url : app.path)

/**
 * Setup tests one app: an `--app-*` flag naming another app once the app step passed would otherwise be ignored.
 * @param {object} ctx @param {AppChoice} choice @param {SetupApp} app the recorded app
 * @param {(ctx: object) => Promise<string | null>} gitTopLevel
 */
export async function assertSameApp(ctx, choice, app, gitTopLevel) {
  const same = await matches(ctx, choice, app, gitTopLevel)
  if (same) return
  throw new CliError(
    `Setup already tests ${describeApp(app)}, so the new app option was not applied. To test a different app, ` +
      'start setup over with `kovo setup --reset --json`, then choose the app again.',
    { exitCode: 8, hint: 'kovo setup --reset --json' },
  )
}

/** @param {object} ctx @param {AppChoice} choice @param {SetupApp} app @param {(ctx: object) => Promise<string | null>} gitTopLevel */
async function matches(ctx, choice, app, gitTopLevel) {
  switch (choice.kind) {
    case 'running_url':
      return app.kind === 'url' && URL.canParse(choice.url) && new URL(choice.url).origin === app.url
    case 'github':
      return app.kind === 'github' && app.url === choice.url
    case 'folder':
      return app.kind !== 'url' && app.path === resolve(/** @type {any} */ (ctx).cwd, choice.path)
    case 'current':
      return app.kind !== 'url' && app.path === (await gitTopLevel(ctx))
    default:
      throw new CliError('Unexpected app option.')
  }
}
