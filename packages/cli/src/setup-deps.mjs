// Production ports of the setup commands (tests override them), and picking the app to test.
import { appFolders, knownFolder, namedFolder } from './app-folder.mjs'
import { gitTopLevel, listCandidates, resolveChoice } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { labDown } from './lab-boot.mjs'
import { stopLabJob } from './lab-lock.mjs'
import { restLab } from './lab-stop.mjs'
import { crlfScripts } from './line-endings.mjs'
import { askLabVendors } from './lab-vendors.mjs'
import { prepareOpenRouter, promptOpenRouterKey, readHiddenLine, saveOpenRouter } from './openrouter-auth.mjs'
import {
  browserSignIn,
  readStagedModel,
  recordListenerFailure,
  stageModel,
  stopSignInListener,
} from './openrouter-signin.mjs'
import { windowsUserKey } from './found-model-key.mjs'
import { startImagePrefetch } from './image-prefetch.mjs'
import { testModelProfile } from './model-credit.mjs'
import { enableModel, listSavedKeys, listSavedModels, moveModel } from './model-in-use.mjs'
import { providerAt, wantedPlace } from './model-providers.mjs'
import { hostPreflightContext, preflight } from './preflight.mjs'
import { resolveHome } from './rpc.mjs'
import { allowWslUp, appDriveNote, runtimeCommandContext, wslNews } from './runtime/index.mjs'
import * as windows from './runtime/windows.mjs'
import { askApp, probeRunningApp, registerRunningApp } from './setup-app.mjs'
import { scanWorkerRemembered } from './scan-worker.mjs'
import { runtimeChoiceDeps } from './setup-runtime.mjs'
import { ask } from './setup-host.mjs'
import { remediation } from './setup-recovery.mjs'
import { jobDeps } from './setup-jobs.mjs'
import { realPath } from './setup-windows.mjs'
import { loadSetupState } from './setup-state.mjs'
import { pullStackImages } from './stack.mjs'
import { CliError } from './util.mjs'

/** @typedef {import('./setup-state.mjs').SetupApp} SetupApp */

/** The app the flags name, if any. */
export function explicitApp(flags) {
  const choices = [
    ['app-current', { kind: 'current' }],
    ['app-folder', { kind: 'folder', path: flags['app-folder'] }],
    ['app-github', { kind: 'github', url: flags['app-github'] }],
    ['app-url', { kind: 'running_url', url: flags['app-url'] }],
  ].filter(([flag]) => flags[flag] !== undefined)
  if (choices.length > 1) throw new CliError('Choose one app option.', { exitCode: 8 })
  return choices[0]?.[1]
}

/**
 * Pick and resolve a repo, folder, GitHub checkout or running origin.
 * @returns {Promise<{kind:'selected', app:SetupApp, crlfScripts:string[]} | {kind:'needs_human', reason:string, fixes:object[], candidates:object[]}>}
 */
export async function pickApp(ctx, flags, deps, interactive) {
  let choice = explicitApp(flags)
  const candidates = await deps.listCandidates(ctx)
  const current = candidates.find(item => item.kind === 'cwd_repo')
  const currentIs = current?.pick.kind === 'folder' ? 'folder' : 'repository'
  const fixes = [
    ...(current
      ? [remediation(`Use the current ${currentIs}`, 'kovo setup --json --app-current')]
      : []),
    remediation('Use another folder on this computer', 'kovo setup --json --app-folder <path>'),
    remediation('Use a GitHub repository, which Kovo clones', 'kovo setup --json --app-github <url>'),
    remediation('Use an app that already runs', 'kovo setup --json --app-url <url>'),
  ]
  if (!choice && interactive) choice = await askApp(deps, current)
  if (!choice)
    return {
      kind: 'needs_human',
      reason: current
        ? `Which app should Kovo test? The current ${currentIs} is ${current.pick.name}.`
        : 'Which app should Kovo test? Choose a folder, a GitHub repository or a running URL.',
      fixes,
      candidates,
    }

  if (choice.kind === 'current' && !current)
    return { kind: 'needs_human', reason: 'No git repository was found here.', fixes, candidates }
  const result = await deps.resolveChoice(
    ctx,
    choice.kind === 'current' ? { kind: 'pick', pick: current.pick } : choice,
  )
  if (result.kind === 'invalid')
    return {
      kind: 'needs_human',
      reason: redactText(`${result.reason} ${result.hint}`),
      fixes,
      candidates,
    }
  if (result.app.kind === 'url') {
    const probe = await deps.probeRunningApp(ctx, result.app.origin)
    if (probe.kind === 'unreachable')
      return {
        kind: 'needs_human',
        reason: `Kovo could not reach ${result.app.origin} from this computer (${probe.reason}). Start the app, or ` +
          'check the URL, then run setup again with the same --app-url.',
        fixes,
        candidates,
      }
  }
  const known = path => {
    const home = resolveHome(ctx)
    return (choice.kind === 'folder' ? namedFolder : knownFolder)(home, appFolders(loadSetupState(home, ctx.now())), path)
  }
  const app =
    result.app.kind === 'url'
      ? { kind: 'url', url: result.app.origin }
      : choice.kind === 'github'
        ? { kind: 'github', url: choice.url, path: result.app.path }
        : { kind: result.app.kind, path: known(result.app.path) }
  // Kovo's own clone has the repository's bytes; a folder the user checked out may not.
  const scripts = app.kind === 'repo' || app.kind === 'folder' ? await deps.crlfScripts(ctx, app.path) : []
  return { kind: 'selected', app, crlfScripts: scripts }
}

/** Production ports; each setup command spreads them under its `overrides`. */
export const setupDeps = {
  ...jobDeps,
  ...runtimeChoiceDeps,
  preflight: (ctx, home) => {
    const { endpoint: modelEndpoint } = providerAt(wantedPlace(loadSetupState(home, ctx.now())))
    return preflight({ ...hostPreflightContext(ctx, home), modelEndpoint })
  },
  pullStackImages,
  browserSignIn,
  windowsUserKey,
  prepareOpenRouter,
  saveOpenRouter,
  testModel: testModelProfile,
  listSavedModels,
  listSavedKeys,
  enableModel,
  moveModel,
  stageModel,
  readStagedModel,
  listCandidates,
  resolveChoice,
  crlfScripts,
  gitTopLevel,
  labDown,
  stopLabJob,
  restLab,
  askLabVendors: (repo, git) => askLabVendors(repo, process.stderr, git),
  ask,
  restartNow: ctx => windows.restartNow(runtimeCommandContext(ctx), { consent: true }),
  stopSignInListener,
  recordListenerFailure,
  promptKey: place => promptOpenRouterKey({ input: process.stdin, output: process.stderr, place }),
  promptCode: signal => readHiddenLine({ input: process.stdin, output: process.stderr, prompt: 'Code (stays hidden): ', signal }),
  allowWslUp,
  wslNews,
  appDriveNote,
  scanWorkerRemembered,
  pickApp,
  probeRunningApp,
  registerRunningApp,
  startImagePrefetch,
  notify: (ctx, title, body, link) => windows.notify(runtimeCommandContext(ctx), title, body, link),
  realPath,
  unregisterResumeTask: ctx => windows.unregisterResumeTask(runtimeCommandContext(ctx)),
}
