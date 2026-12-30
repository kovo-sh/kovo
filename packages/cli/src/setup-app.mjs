// `kovo setup` app helpers beside the step machine: a running-URL app is checked from this computer and registered
// as a project, and an app flag that names another app than the chosen one changes the app.
import { randomUUID } from 'node:crypto'
import { resolve } from 'node:path'
import { appFolders, knownFolder, namedFolder } from './app-folder.mjs'
import { redactText } from './fix-prompt.mjs'
import { currentPlace, folderPlace, placeRefusal } from './folder-place.mjs'
import { httpRequest } from './http.mjs'
import { labProjectName } from './lab-engine.mjs'
import { markStoppedByDown } from './lab-folders.mjs'
import { readLabRecord } from './lab-record.mjs'
import { labsComingBack } from './nested-labs.mjs'
import { outsideRequest, proxyUse } from './outside-request.mjs'
import { rpcCall } from './rpc.mjs'
import { isPassed, saveSetupState, withoutLeftLab, withOtherApp } from './setup-state.mjs'
import { CliError, isLoopbackHostname } from './util.mjs'

const PROBE_TIMEOUT_MS = 10_000

/**
 * One GET to the running app from this computer. Any HTTP answer (even 401 or 500) proves something listens there. Over https a
 * proxy only passes on a connection, and the answer in it is the app's. An http request it would answer itself when the app is
 * down, and nothing in that answer says for certain whose it is: so an http app is asked directly.
 * @param {{ request?: typeof outsideRequest }} ctx @param {string} origin
 * @returns {Promise<{ kind: 'reachable', status: number } | { kind: 'unreachable', reason: string }>}
 */
export async function probeRunningApp(ctx, origin) {
  const { protocol, hostname } = new URL(origin)
  const plain = protocol === 'http:'
  const request = ctx.request ?? (plain ? httpRequest : outsideRequest)
  try {
    const res = await request(origin, { method: 'GET', headers: { accept: 'text/html,*/*' }, timeoutMs: PROBE_TIMEOUT_MS })
    return { kind: 'reachable', status: res.status }
  } catch (error) {
    const reason = redactText(error?.message ?? error, { max: 300 })
    const pastProxy = plain && !isLoopbackHostname(hostname) && proxyUse(process.env).kind === 'used'
    const how = '; Kovo asked it directly, because a proxy can answer an http address in place of the app'
    return { kind: 'unreachable', reason: pastProxy ? `${reason}${how}` : reason }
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

/**
 * Why Kovo cannot test the folder this setup call is about, asked before setup does anything (on Windows it may otherwise
 * end in an admin prompt and a restart first): the folder a flag names, else, before setup's first step has passed, the
 * current one, which setup would offer when it is in a git repository. Later calls without a flag go on: setup's own
 * "check again" command names no app, and the app step never offers a folder Kovo cannot test.
 * @param {{ platform: string, cwd: string, env: Record<string, string | undefined> }} ctx
 * @param {AppChoice | undefined} choice @param {import('./setup-state.mjs').SetupState} state
 * @param {(ctx: object) => Promise<string | null>} gitTopLevel
 * @returns {Promise<import('./folder-place.mjs').FolderRefusal | null>}
 */
export async function appPlaceRefusal(ctx, choice, state, gitTopLevel) {
  if (choice?.kind === 'folder') return placeRefusal(folderPlace(ctx, choice.path))
  if (choice?.kind === 'current') return placeRefusal(currentPlace(ctx))
  if (choice !== undefined || state.app !== null || isPassed(state.steps.preflight)) return null
  const place = currentPlace(ctx)
  const offered = place.kind === 'lost' || (place.kind !== 'here' && (await gitTopLevel(ctx)) !== null)
  return offered ? placeRefusal(place) : null
}

/** @param {SetupApp} app */
const describeApp = app => (app.kind === 'url' ? app.url : app.kind === 'github' ? app.url : app.path)

/**
 * An `--app-*` flag while an app is chosen: when it names another one, setup tests that from now on. Nothing changes when the
 * new app cannot be used, or while a scan of the old one has not finished.
 * @param {object} ctx with KOVO_HOME set @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {AppChoice} choice @param {object} flags @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @returns {Promise<{ kind: 'same' } | { kind: 'changed', state: import('./setup-state.mjs').SetupState, app: SetupApp,
 *   crlfScripts: string[], note: string }
 *   | Extract<Awaited<ReturnType<typeof import('./setup-deps.mjs').pickApp>>, { kind: 'needs_human' }>>}
 */
export async function changeApp(ctx, home, state, choice, flags, deps) {
  const old = /** @type {SetupApp} */ (state.app)
  const known = path => (choice.kind === 'folder' ? namedFolder : knownFolder)(home, appFolders(state), path)
  if (await matches(ctx, choice, old, deps.gitTopLevel, known)) return { kind: 'same' }
  if (isPassed(state.steps.start)) assertNoScan((await deps.sandboxUse(ctx, home)).scans, old)
  const picked = await deps.pickApp(ctx, flags, deps, false)
  if (picked.kind === 'needs_human') return picked
  const { app, crlfScripts } = picked
  if (describeApp(app) === describeApp(old)) return { kind: 'same' }
  const next = withOtherApp(state, app, ctx.now())
  saveSetupState(home, next)
  const note = `Kovo now tests ${describeApp(app)} instead of ${describeApp(old)}; the sandbox and the model key stay as they are.`
  return { kind: 'changed', state: next, app, crlfScripts, note }
}

/** @param {import('./runtime/linux.mjs').ScanUse} scans @param {SetupApp} app */
function assertNoScan(scans, app) {
  const kept = `so Kovo still tests ${describeApp(app)}`
  switch (scans.kind) {
    case 'none':
      return
    case 'unfinished':
      throw new CliError(`A scan has not finished (${scans.ids.join(', ')}), ${kept}.`, {
        exitCode: 8,
        hint: 'Wait until the scan has finished, or stop it (`kovo runs stop <run-id>`), then choose the app again.',
      })
    case 'unknown':
      throw new CliError(`Kovo could not check whether a scan is running (${redactText(scans.reason)}), ${kept}.`, {
        exitCode: 8,
        hint: 'Run `kovo doctor` to see what is wrong, then choose the app again.',
      })
    default:
      throw new CliError('Unexpected scan state.')
  }
}

/**
 * Stop the labs of the apps the user moved on from, once the sandbox runs, so that Docker does not start them again by itself: that
 * would keep a lab whose folder lies inside or around one of theirs from starting. No user stopped them, so choosing such an app again
 * starts its lab without a question. One that does not stop is tried again by the next setup call. @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {typeof import('./setup-deps.mjs').setupDeps} deps @param {(text: string) => void} say
 * @returns {Promise<import('./setup-state.mjs').SetupState>}
 */
export async function stopLeftLabs(ctx, home, state, deps, say) {
  let next = state
  for (const path of state.leftLabs ?? []) {
    const project = labProjectName(path)
    // `kovo down` stopped it, and Kovo does not start it by itself: it stays on the list of those, which setup, `kovo up` and status name.
    const isNamed = labsComingBack(ctx, home).off.some(({ repo }) => repo === path)
    const stop = await deps.restLab(ctx, deps.labEngine(ctx, home), home, project, 'end')
    if (isNamed) markStoppedByDown(home, project, path)
    if (stop.kind === 'failed') {
      say(`Kovo could not stop the lab of ${path} (${redactText(stop.reason)}); the next \`kovo setup --json\` tries again.`)
      continue
    }
    if (stop.kind === 'stopped' || readLabRecord(home, project) !== null)
      say(`The lab of ${path} is stopped, and its data was kept.`)
    saveSetupState(home, (next = withoutLeftLab(next, path)))
  }
  return next
}

/**
 * @param {object} ctx @param {AppChoice} choice @param {SetupApp} app @param {(ctx: object) => Promise<string | null>} gitTopLevel
 * @param {(path: string) => string} known the path Kovo knows a folder by
 */
async function matches(ctx, choice, app, gitTopLevel, known) {
  switch (choice.kind) {
    case 'running_url':
      return app.kind === 'url' && URL.canParse(choice.url) && new URL(choice.url).origin === app.url
    case 'github':
      return app.kind === 'github' && app.url === choice.url
    case 'folder':
      return app.kind !== 'url' && app.path === known(resolve(/** @type {any} */ (ctx).cwd, choice.path))
    case 'current': {
      const top = await gitTopLevel(ctx)
      return app.kind !== 'url' && top !== null && app.path === known(top)
    }
    default:
      throw new CliError('Unexpected app option.')
  }
}

/**
 * The terminal app menu, numbered from 1 over the choices available here; one retry, then no choice.
 * @param {{ ask: (question: string) => Promise<string> }} deps
 * @param {{ pick: { name: string } } | undefined} current the current git repository, when there is one
 * @returns {Promise<{kind:'current'} | {kind:'folder', path:string} | {kind:'github', url:string} | {kind:'running_url', url:string} | undefined>}
 */
export async function askApp(deps, current) {
  const options = [
    ...(current ? [{ label: 'This repo', pick: async () => ({ kind: 'current' }) }] : []),
    { label: 'Folder', pick: async () => ({ kind: 'folder', path: await deps.ask('App folder: ') }) },
    { label: 'GitHub repository', pick: async () => ({ kind: 'github', url: await deps.ask('GitHub repository URL: ') }) },
    { label: 'Running URL', pick: async () => ({ kind: 'running_url', url: await deps.ask('Running app URL: ') }) },
  ]
  const menu = options.map((option, index) => `${index + 1}. ${option.label}`).join('\n')
  const question = `Which app should Kovo test?${current ? ` Current repo: ${current.pick.name}.` : ''}\n${menu}\n> `
  for (const prompt of [question, `Type a number from 1 to ${options.length}.\n${menu}\n> `]) {
    const answer = String(await deps.ask(prompt)).trim()
    const number = answer === '' ? Number.NaN : Number(answer)
    const option = Number.isInteger(number) && number >= 1 ? options[number - 1] : undefined
    if (option) return option.pick()
  }
  return undefined
}
