// Resumable onboarding. The state file contains progress only. A Windows sign-in staged for reboot is DPAPI-encrypted.
import { rmSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { AGENT_EXIT_CODES } from './agent-envelope.mjs'
import { JOB_STARTING } from './background-job.mjs'
import { gitTopLevel, listCandidates, resolveChoice } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { labDown, labProjectName, LAB_COMPOSE_FILE } from './lab-boot.mjs'
import { buildHostsNote } from './lab-build-hosts.mjs'
import { purgeLabClerk } from './lab-clerk.mjs'
import { stopLabJob } from './lab-lock.mjs'
import { planLab } from './lab-plan.mjs'
import { saveLabEntry } from './lab-state.mjs'
import { crlfScripts, withCrlfWarning } from './line-endings.mjs'
import { labScopedEmit, resolveLabRepo } from './lab-repo.mjs'
import { askLabVendors, scopeVendorQuestions } from './lab-vendors.mjs'
import { connectOpenRouter, prepareOpenRouter, promptOpenRouterKey, saveOpenRouter } from './openrouter-auth.mjs'
import {
  browserSignIn,
  pendingKeyFile,
  readStagedModel,
  recordListenerFailure,
  stageModel,
  stopSignInListener,
} from './openrouter-signin.mjs'
import { startImagePrefetch } from './image-prefetch.mjs'
import { withInstallBehind } from './install-behind.mjs'
import { creditWarning, recheckModelCredit, testModelProfile, withCreditWarning } from './model-credit.mjs'
import { hostPreflightContext, preflight } from './preflight.mjs'
import { resolveHome } from './rpc.mjs'
import { runtimeCommandContext } from './runtime/index.mjs'
import * as windows from './runtime/windows.mjs'
import {
  advance,
  applyOutcome,
  isPassed,
  labProjectId,
  loadSetupState,
  modelKeyChoice,
  nextStep,
  recordDriver,
  reset,
  runStep,
  saveSetupState,
  SETUP_STEPS,
  statusData,
} from './setup-state.mjs'
import { askApp, assertSameApp, probeRunningApp, registerRunningApp } from './setup-app.mjs'
import { acquireSetupLock, activeSetupRun } from './setup-lock.mjs'
import { commitOfferText, labCommitOffer } from './lab-commit-offer.mjs'
import { readyReader, readyReport } from './setup-ready.mjs'
import { chooseLinuxRuntime, runtimeChoiceDeps, runtimeFlag, withNote } from './setup-runtime.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { ask, bootId, openBrowser } from './setup-host.mjs'
import { emitKeyPromptIssue, emitKeySaved, emitTypedKeyIssue, keyPromptMode } from './setup-key-prompt.mjs'
import { restartStatusWithSignIn, settleSkippedSignIn } from './signin-failure.mjs'
import {
  handleRestart,
  labSource,
  notifyStopped,
  restartChoices,
  setupSurface,
  waitingRestartSignIn,
  windowOutput,
  windowProgressLine,
} from './setup-windows.mjs'
import {
  completed,
  connectModel,
  emitRuntimeIssue,
  failed,
  FINISH_MODEL_KEY,
  localConnection,
  liveSignInUrl,
  modelKeyProgress,
  modelKeySource,
  modelOutcome,
  needsHuman,
  normalizeRemediation,
  remediation,
  runtimeOutcome,
} from './setup-recovery.mjs'
import {
  emitRunning,
  installRuntimeJob,
  jobDeps,
  JOB_WAIT_MS,
  LAB_BOOT,
  labData,
  kovoFixes,
  labBootFixes,
  labOutcome,
  labRecorded,
  liveLabBoot,
  pollLabTask,
  pollTask,
  probeLab,
  progressText,
  rebootLab,
  reviveLab,
  reviveStack,
  runningJobData,
  setupRunStatus,
  startRevival,
  stepJobStatus,
} from './setup-jobs.mjs'
import { pullStackImages } from './stack.mjs'
import { serverStatus } from './server-pin.mjs'
import { CliError } from './util.mjs'

const STEP_COMMAND_RESUME = 'kovo setup --json'
const STATUS = 'kovo status --json'
/** Step progress lines; `model_key` depends on the key source (`modelKeyProgress`). */
const progress = {
  preflight: 'Checking this computer (about 5 seconds)',
  runtime: 'Preparing the sandbox (a few seconds to several minutes)',
  start: 'Starting Kovo (about 5 minutes the first time, mostly loading the images; faster later)',
  app: 'Choosing the app (about a minute, plus time to clone if needed)',
  lab_boot: 'Starting the app in the lab (typically a few minutes)',
  ready: 'Finishing setup (a few seconds)',
}
/** @typedef {keyof typeof AGENT_EXIT_CODES} Status */
/** @typedef {import('./setup-state.mjs').SetupApp} SetupApp */

export { onboardingCommand } from './setup-envelope.mjs'
export { cmdUninstall } from './setup-uninstall.mjs'

function explicitApp(flags) {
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
async function pickApp(ctx, flags, deps, interactive) {
  let choice = explicitApp(flags)
  const candidates = await deps.listCandidates(ctx)
  const current = candidates.find(item => item.kind === 'cwd_repo')
  const fixes = [
    ...(current
      ? [remediation('Use the current repository', 'kovo setup --json --app-current')]
      : []),
    remediation('Choose a folder, a GitHub repository or a running app', 'kovo setup'),
  ]
  if (!choice && interactive) choice = await askApp(deps, current)
  if (!choice)
    return {
      kind: 'needs_human',
      reason: current
        ? `Which app should Kovo test? The current repository is ${current.pick.name}.`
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
  const app =
    result.app.kind === 'url'
      ? { kind: 'url', url: result.app.origin }
      : choice.kind === 'github'
        ? { kind: 'github', url: choice.url, path: result.app.path }
        : { kind: result.app.kind, path: result.app.path }
  // Kovo's own clone has the repository's bytes; a folder the user checked out may not.
  const scripts = app.kind === 'repo' || app.kind === 'folder' ? await deps.crlfScripts(ctx, app.path) : []
  return { kind: 'selected', app, crlfScripts: scripts }
}

const winCtx = ctx => ({ ...runtimeCommandContext(ctx), fs: fsp, homedir: () => ctx.homedir })

const setupDeps = {
  ...jobDeps,
  ...runtimeChoiceDeps,
  preflight: (ctx, home) => preflight(hostPreflightContext(ctx, home)),
  pullStackImages,
  browserSignIn,
  connectOpenRouter,
  prepareOpenRouter,
  saveOpenRouter,
  testModel: testModelProfile,
  stageModel,
  readStagedModel,
  listCandidates,
  resolveChoice,
  crlfScripts,
  gitTopLevel,
  labDown,
  stopLabJob,
  askLabVendors: repo => askLabVendors(repo, process.stderr),
  openBrowser,
  bootId,
  ask,
  restartNow: ctx => windows.restartNow(runtimeCommandContext(ctx), { consent: true }),
  stopSignInListener,
  recordListenerFailure,
  promptKey: () => promptOpenRouterKey({ input: process.stdin, output: process.stderr }),
  pickApp,
  probeRunningApp,
  registerRunningApp,
  startImagePrefetch,
  notify: (ctx, title, body, url) => windows.notify(runtimeCommandContext(ctx), title, body, url),
  unregisterResumeTask: ctx => windows.unregisterResumeTask(runtimeCommandContext(ctx)),
  importRepo: (ctx, repo) => windows.importRepo(winCtx(ctx), repo),
}

/** @param {object} overrides setup port overrides for hermetic flow tests */
export async function cmdSetup(ctx, flags, overrides = {}) {
  // The window surface never depends on a TTY; its final lines share the window's margin.
  const windowed = setupSurface(ctx, flags, false).kind === 'resume_window'
  return onboardingCommand(windowed ? windowOutput(ctx, process.stderr.columns ?? null) : ctx, flags, 'setup', async plainEmit => {
    const emit = withInstallBehind(plainEmit, ctx)
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(ctx)
    const tty = overrides.interactive ?? Boolean(process.stdin.isTTY && process.stderr.isTTY)
    const surface = setupSurface(ctx, flags, tty)
    const interactive = surface.kind === 'terminal'
    explicitApp(flags)
    runtimeFlag(ctx, flags)
    if (flags['key-stdin'] && process.stdin.isTTY)
      throw new CliError(
        'Pipe the OpenRouter key into --key-stdin, or sign in through the browser.',
        { exitCode: 8 },
      )
    if (flags['restart-now'] && flags['restart-later'])
      throw new CliError('Choose one restart option.', { exitCode: 8 })
    if (flags['skip-model-key'] && (flags['key-stdin'] || flags['key-prompt'] || flags['model-key']))
      throw new CliError('Choose either --skip-model-key or a way to add the key.', { exitCode: 8 })
    if (flags['key-prompt'] && flags['key-stdin'])
      throw new CliError('Choose either --key-prompt or --key-stdin.', { exitCode: 8 })
    let typed = null
    if (flags['key-prompt']) {
      const got = await deps.promptKey()
      if (got.kind !== 'key') return emitKeyPromptIssue(ctx, emit, got)
      // From here on the typed key takes the exact `--key-stdin` path.
      typed = got.key
      const readStdin = async () => typed ?? ''
      flags = { ...flags, 'key-stdin': true }
      const { connectOpenRouter: connect, prepareOpenRouter: prepare } = deps
      deps.connectOpenRouter = (c, conn, options) => connect(c, conn, { ...options, readStdin })
      deps.prepareOpenRouter = (c, options) => prepare(c, { ...options, readStdin })
    }
    const lock = acquireSetupLock(home, ctx.now())
    if (lock.kind === 'busy') {
      const { pid, step, startedAt } = lock.owner
      return withCreditWarning(emit, home, () => ctx.now())(
        'needs_human',
        `Kovo setup is already running (step: ${step ?? 'starting'}). Wait a few seconds, then check progress.`,
        { setupRun: { kind: 'already_running', pid, step, startedAt } },
        [remediation('Check setup progress', 'kovo status --json')],
      )
    }
    const window = surface.kind === 'resume_window'
    let shown = null
    /** `print`: false for a step that is skipped or already answered (only steps that run are printed). */
    const show = (step, print) => {
      lock.setStep(step)
      if (!print) return
      const text = step === 'model_key' ? modelKeyProgress(modelKeySource(ctx, home, flags)) : progress[step]
      if (interactive) ctx.err(`[kovo] ${text}`)
      // The window re-polls a running job: print each step line once.
      if (window && shown !== step) ctx.err(windowProgressLine(SETUP_STEPS, step, text))
      shown = step
    }
    let stop = null
    let lastProgress = null
    const recordEmit = (status, message, data = {}, ...rest) => {
      stop = { status, message, data }
      // The window has no agent to call back: it keeps polling a running job and prints its progress instead.
      if (window && data.next?.kind === 'running') {
        const line = `        ${progressText(data.job.progress)}`
        // A job that has not published progress yet has nothing to show under its step line.
        const placeholder = data.job.progress.label === JOB_STARTING.label && data.job.progress.step === JOB_STARTING.step
        if (line !== lastProgress && !placeholder) ctx.err(line)
        lastProgress = line
        return AGENT_EXIT_CODES[status]
      }
      return emit(status, message, data, ...rest)
    }
    try {
      let code
      do {
        stop = null
        const report = withCreditWarning(recordEmit, home, () => ctx.now())
        code = await runSetup(ctx, flags, deps, home, surface.kind, show, report)
      } while (window && stop?.data?.next?.kind === 'running')
      if (window && stop) await notifyStopped(ctx, deps, stop, home)
      return code
    } catch (error) {
      if (window) await notifyStopped(ctx, deps, { status: 'error', message: String(error?.message ?? error), data: {} }, home)
      throw error
    } finally {
      typed = null
      lock.release()
    }
  })
}

/** @param {import('./setup-windows.mjs').SetupSurface['kind']} surface */
async function runSetup(ctx, flags, deps, home, surface, show, recordEmit) {
  const interactive = surface === 'terminal'
  const deadline = ctx.now() + JOB_WAIT_MS
  if (flags.reset) {
    reset(home, ctx.now())
    rmSync(pendingKeyFile(home), { force: true })
    deps.stopSignInListener(home)
  }

  let state = loadSetupState(home, ctx.now())
  // An agent's call marks setup agent-driven: a `--key-prompt` in the user's terminal then saves the key and stops.
  const driven = recordDriver(state, surface, ctx.now())
  if (driven !== state) saveSetupState(home, (state = driven))
  // No agent has driven setup: a terminal `--key-prompt` goes on through the later steps like plain `kovo setup`.
  // Decided here, before a pending Windows restart is handled.
  const keyPrompt = keyPromptMode(flags, state, interactive)
  // Persist the model-key choice so a "Later" given before a Windows restart is honored after it.
  const keyChoice = modelKeyChoice(flags, state)
  // Skipping the key settles a failed sign-in at once (also before a Windows restart, when the step is not next).
  const settled = keyChoice === 'skip' ? settleSkippedSignIn(state) : state
  if (keyChoice !== (state.modelKeyChoice ?? 'ask') || settled !== state) {
    state = { ...settled, modelKeyChoice: keyChoice }
    saveSetupState(home, state)
  }
  flags = { ...flags, 'skip-model-key': keyChoice === 'skip' }
  // "Later" for the key: a browser sign-in listener an earlier call started has no one to wait for.
  if (keyChoice === 'skip') deps.stopSignInListener(home)
  const chosen = await chooseLinuxRuntime(ctx, flags, deps, home, state)
  state = chosen.state
  let emit = withNote(recordEmit, chosen.note)
  /** What a lab boot this call finished learned about its build hosts, for the final message. */
  let learned = ''
  const requestedApp = explicitApp(flags)
  if (requestedApp !== undefined && isPassed(state.steps.app) && state.app !== null)
    await assertSameApp(ctx, requestedApp, state.app, deps.gitTopLevel)
  if ((flags['restart-now'] || flags['restart-later']) && !state.restartPending) {
    throw new CliError('Kovo is not waiting for a Windows restart.', { exitCode: 8 })
  }
  const runtime = deps.runtime(ctx, interactive)
  if (state.restartPending && state.restart?.bootId === (await deps.bootId(ctx))) {
    return handleRestart(ctx, flags, deps, runtime, state, home, interactive, show, emit, keyPrompt)
  }
  if (state.restartPending && state.restart?.choice === 'pending') {
    state = { ...state, restart: { ...state.restart, choice: 'later' } }
    saveSetupState(home, state)
  }
  const local = { ...ctx, env: { ...ctx.env, KOVO_HOME: home } }
  // A revival that runs a step's job shows that step, like the step machine below does.
  const announce = step => show(step, true)
  // The window shows a lab failure but leaves it for the agent, which must read it before another boot starts.
  const reader = surface === 'resume_window' ? 'window' : 'agent'
  const live = await reviveStack(local, home, state, deps, deadline, announce, reader)
  if (live.kind !== 'live') return emitStart(emit, state, 'start', live)
  state = (await recheckModelCredit(ctx, home, state, deps.testModel)).state
  const lab = live.lab === 'proven' ? live : await reviveOrRebootLab(ctx, local, home, state, deps, runtime, deadline, announce, reader)
  if (lab.kind !== 'live') return emitLabRevival(emit, state, lab)
  const finishSkipped = flags['model-key'] || flags['key-stdin']
  // A skipped key, or a saved one without credit (a new sign-in can pick a higher per-key limit).
  if (finishSkipped && (state.steps.model_key.status === 'skipped' || creditWarning(state) !== null)) {
    show('model_key', true)
    const outcome = modelOutcome(await connectModel(ctx, home, flags, deps), liveSignInUrl(ctx, home, flags))
    // A redo only records success: the skipped record keeps later steps valid until the key is saved.
    if (outcome.kind !== 'done' && keyPrompt.kind !== 'none') return emitTypedKeyIssue(ctx, emit, flags, state, outcome)
    if (outcome.kind !== 'done')
      return emit(
        outcome.kind === 'needs_human' ? 'needs_human' : 'error',
        outcome.reason,
        { ...statusData(state), ...outcome.data },
        outcome.fixes ?? outcome.remediation,
      )
    state = advance(home, 'model_key', outcome, ctx.now())
  }
  // With an agent driving, `--key-prompt` runs in the user's own terminal only to take the key.
  if (keyPrompt.kind === 'save_and_stop' && state.steps.model_key.status === 'done') return emitKeySaved(emit, flags, state)

  // Setup was already finished: this call only revived it (engine, server, lab).
  const revivedOnly = nextStep(state) === null
  for (let step = nextStep(state); step !== null; step = nextStep(state)) {
    const answered =
      (step === 'model_key' && flags['skip-model-key']) ||
      (step === 'app' && (state.app !== null || explicitApp(flags) !== undefined)) ||
      (step === 'lab_boot' && state.app?.kind === 'url')
    show(step, !answered)
    const stepStarted = ctx.now()
    let outcome
    switch (step) {
      case 'preflight': {
        const checked = await deps.preflight(ctx, home)
        const { facts, checks, warnings } = checked
        outcome =
          checked.kind === 'ready'
            ? completed({ facts, checks, warnings })
            : {
                ...failed(checked.reason, normalizeRemediation(checked.remediation)),
                data: { facts, checks, warnings },
              }
        break
      }
      case 'runtime': {
        // A background job on Windows (UAC dialog, WSL install) and Linux (VM download and first boot), so no call
        // blocks for minutes.
        const inJob = ctx.platform === 'win32' || ctx.platform === 'linux'
        const job = inJob ? await installRuntimeJob(local, home, deps, deadline, reader) : null
        if (job?.kind === 'running') return emitRunning(emit, state, step, job.poll)
        const result = job ? job.result : await runtime.install()
        outcome = runtimeOutcome(result)
        if (!job && result.kind === 'ready') local.stackRuntime = result
        if (outcome.kind === 'done' && typeof outcome.details.notice === 'string') ctx.err(`[kovo] ${outcome.details.notice}`)
        if (outcome.kind === 'restart_required') {
          const bootId = await deps.bootId(ctx)
          state = {
            ...applyOutcome(state, step, outcome, ctx.now()),
            restart: { bootId, choice: 'pending' },
          }
          saveSetupState(home, state)
          appendSetupLog(home, `step=runtime outcome=restart_required ms=${Math.max(0, Math.floor(ctx.now() - stepStarted))}`)
          return handleRestart(ctx, flags, deps, runtime, state, home, interactive, show, emit, keyPrompt)
        }
        break
      }
      case 'start': {
        // Starting Kovo can take minutes: it runs in a background job and this call reports progress.
        const started = startRevival(await pollTask(local, home, { kind: 'start' }, deps, deadline, reader))
        if (started.kind !== 'live') return emitStart(emit, state, step, started)
        outcome = completed({ url: localConnection(local, home).origin })
        break
      }
      case 'model_key': {
        outcome = flags['skip-model-key']
          ? { kind: 'skipped', reason: 'Skipped. Add an OpenRouter key later in the dashboard.' }
          : modelOutcome(await connectModel(ctx, home, flags, deps), liveSignInUrl(ctx, home, flags))
        break
      }
      case 'app': {
        const result = state.app
          ? { kind: 'selected', app: state.app, crlfScripts: [] }
          : await pickApp(local, flags, deps, interactive)
        if (result.kind === 'selected' && result.app.kind !== 'url')
          emit = withCrlfWarning(emit, ctx, result.app.path, result.crlfScripts)
        outcome =
          result.kind === 'selected'
            ? { kind: 'done', app: result.app }
            : {
                ...needsHuman(result.reason, 'Choose the app to test.'),
                data: { candidates: result.candidates },
                fixes: result.fixes,
              }
        break
      }
      case 'lab_boot': {
        if (state.app.kind === 'url') {
          const project = await deps.registerRunningApp(ctx, localConnection(local, home), state.app.url)
          outcome =
            project.kind === 'registered'
              ? completed({ kind: 'skipped', url: state.app.url, projectId: project.projectId })
              : failed(project.reason, [remediation('Retry registering the app', STEP_COMMAND_RESUME)])
          break
        }
        const repo = state.app.path
        const live = liveLabBoot(home, repo, ctx.now())
        const source = live?.source ?? (await labSource(ctx, deps, runtime, repo))
        if (source.kind === 'blocked') {
          outcome = failed(redactText(source.reason), [remediation('Retry the lab boot', LAB_BOOT)])
          break
        }
        const projectId = labProjectId(state, repo)
        const task = live?.task ?? {
          kind: 'lab_boot', repo, labRoot: source.path, source: source.kind, composeFile: LAB_COMPOSE_FILE,
          service: null, port: null, projectId, learnBuildHosts: false,
        }
        const poll = await pollLabTask(local, home, task, deps, deadline, reader)
        if (poll.kind === 'running') return emitRunning(emit, state, step, poll)
        const result = poll.kind === 'finished' ? poll.result : { kind: 'error', reason: poll.reason, fixes: [] }
        outcome = labOutcome(result, { ...labData(result), source })
        if (result.kind === 'ready') learned = buildHostsNote(result.buildHosts)
        break
      }
      case 'ready': {
        // Setup ends in the chat: no browser opens and no sign-in link is spent (`kovo login` mints one on request).
        // Setup is finished: the logon task that resumes it after a restart has done its job.
        if (ctx.platform === 'win32') await deps.unregisterResumeTask(ctx)
        outcome = completed({ dashboardUrl: localConnection(ctx, home).origin })
        break
      }
      default:
        throw new CliError('Unexpected setup step.')
    }

    state = advance(home, step, outcome, ctx.now())
    appendSetupLog(home, `step=${step} outcome=${outcome.kind} ms=${Math.max(0, Math.floor(ctx.now() - stepStarted))}`)
    if (outcome.kind === 'skipped') continue
    if (outcome.kind === 'done') {
      if (step === 'model_key') rmSync(pendingKeyFile(home), { force: true })
      if (step === 'model_key' && keyPrompt.kind === 'save_and_stop') return emitKeySaved(emit, flags, state)
      continue
    }
    if (step === 'model_key' && keyPrompt.kind !== 'none') return emitTypedKeyIssue(ctx, emit, flags, state, outcome)
    const status =
      outcome.kind === 'needs_human'
        ? 'needs_human'
        : outcome.kind === 'pending'
          ? 'lab_file_needed'
          : step === 'lab_boot'
            ? 'lab_boot_failed'
            : step === 'runtime' || step === 'preflight'
              ? 'env_missing'
              : 'error'
    return emit(
      status,
      outcome.reason,
      { ...statusData(state), ...outcome.data },
      outcome.fixes ?? outcome.remediation ?? [remediation(outcome.action)],
    )
  }
  // The steps this call ran (e.g. `start` after an engine switch) may have left a booted lab down: never report ready
  // before the lab answers again.
  if (!revivedOnly) {
    const after = await reviveOrRebootLab(ctx, local, home, state, deps, runtime, deadline, announce, reader)
    if (after.kind !== 'live') return emitLabRevival(emit, state, after)
  }
  // A revive that ends ready records a fresh `ready`: the window a failed revive left open closes on that signal.
  if (revivedOnly) state = advance(home, 'ready', completed(state.steps.ready.details), ctx.now())
  // Only the dashboard origin: a `delivered` flag an older setup recorded no longer means anything.
  const { dashboardUrl } = state.steps.ready.details
  const readyFor = readyReader(surface, state)
  const report = readyReport(ctx, { dashboardUrl }, readyFor)
  // Only the agent asks the user about committing `.kovo/`, and only for an app in a git repo.
  const appRepo = state.app === null || state.app.kind === 'url' ? null : state.app.path
  const commit = readyFor === 'agent' ? commitOfferText(labCommitOffer(appRepo)) : ''
  return emit('ok', `${report.message}${learned}${commit}`, { ...statusData(state), dashboardUrl, ...report.data }, [
    ...report.fixes,
    ...skippedFixes(state),
  ])
}

/** A lab revival that did not end live. @param {Exclude<import('./setup-jobs.mjs').LabRevival, { kind: 'live' | 'unrecorded' }>} lab */
function emitLabRevival(emit, state, lab) {
  if (lab.kind === 'running') return emitRunning(emit, state, 'lab_boot', lab.poll)
  if (lab.kind !== 'failed') throw new CliError('Unexpected lab revival result.')
  const data = { ...statusData(state), ...labData(lab.result), restored: false }
  if (lab.result.kind === 'lab_file_missing') {
    const gone = `The lab stopped, and its lab file ${lab.result.path} is gone. Write it again.`
    return emit('lab_file_needed', gone, data, labBootFixes(lab.result))
  }
  const hint = lab.result.kind === 'failed' ? lab.result.hint : 'reason' in lab.result ? lab.result.reason : ''
  return emit('lab_boot_failed', `The lab stopped (for example after a restart) and Kovo could not restore it. ${hint}`, data, [
    ...kovoFixes(lab.result),
    remediation('Boot the lab again', LAB_BOOT),
  ])
}

/** True when setup booted a lab that no longer answers from Kovo's network, or that Kovo has no record of. */
async function labIsDown(ctx, home, state, deps) {
  return (await probeLab(ctx, home, state.app.path, deps, ctx.now() + JOB_WAIT_MS)).kind !== 'live'
}

/**
 * Restore a booted lab that went down; boot it again (reusing setup's project) when Kovo has no record of it. A poll
 * of a reboot under way keeps its task and source: the repo is copied (into the WSL distro) only when a boot starts.
 * @param {import('./setup-jobs.mjs').JobReader} reader
 * @returns {Promise<Exclude<import('./setup-jobs.mjs').LabRevival, { kind: 'unrecorded' }>>}
 */
async function reviveOrRebootLab(ctx, local, home, state, deps, runtime, deadline, announce, reader) {
  const lab = await reviveLab(local, home, state, deps, deadline, announce, reader)
  if (lab.kind !== 'unrecorded') return lab
  const repo = state.app.path
  const live = liveLabBoot(home, repo, ctx.now())
  if (live) return rebootLab(local, home, live.task, deps, deadline, announce, reader)
  const source = await labSource(ctx, deps, runtime, repo)
  if (source.kind === 'blocked') return { kind: 'failed', result: { kind: 'error', reason: redactText(source.reason), fixes: [] } }
  const projectId = labProjectId(state, repo)
  const task = {
    kind: 'lab_boot', repo, labRoot: source.path, source: source.kind, composeFile: LAB_COMPOSE_FILE,
    service: null, port: null, projectId, learnBuildHosts: false,
  }
  return rebootLab(local, home, task, deps, deadline, announce, reader)
}

/** A start job that did not leave Kovo live. @param {import('./setup-jobs.mjs').StackRevival} started */
function emitStart(emit, state, step, started) {
  switch (started.kind) {
    case 'running':
      return emitRunning(emit, state, step, started.poll)
    case 'issue':
      return emitRuntimeIssue(emit, state, started.result)
    case 'error':
      return emit('error', redactText(started.reason), statusData(state), [
        ...started.fixes,
        remediation('Retry starting Kovo', STEP_COMMAND_RESUME),
      ])
    default:
      throw new CliError('Unexpected start result.')
  }
}

function skippedFixes(state) {
  return state.steps.model_key.status === 'skipped'
    ? [remediation('Add the OpenRouter key now, or later in the dashboard', FINISH_MODEL_KEY)]
    : []
}

/** @param {object} overrides setup port overrides for hermetic tests */
export async function cmdSetupStatus(ctx, flags, overrides = {}) {
  return onboardingCommand(ctx, flags, 'status', async plainEmit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(ctx, flags.dir)
    const emit = withCreditWarning(withInstallBehind(plainEmit, ctx), home, () => ctx.now())
    const run = activeSetupRun(home)
    // A finished background sign-in that failed is reported (and recorded) at once; no listener is started.
    const onDisk = loadSetupState(home, ctx.now())
    const loaded = run ? onDisk : (await recheckModelCredit(ctx, home, onDisk, deps.testModel)).state
    const state = (run ? null : deps.recordListenerFailure(home, ctx.now())) ?? loaded
    // The pinned server image and the running one the last start verified (`kovo doctor` re-reads it live).
    const data = { ...statusData(state), server: serverStatus(ctx, home) }
    if (run) {
      // Records of the parked steps describe the previous run, not this one.
      const steps = data.steps.map(rec =>
        isPassed(rec)
          ? rec
          : { step: rec.step, status: rec.step === run.step ? 'running' : 'pending' },
      )
      const step = run.step ?? data.next.step ?? 'preflight'
      const live = setupRunStatus(home, state, step, ctx.now())
      return emit(
        'ok',
        live.message,
        {
          ...data,
          steps,
          setupRun: { kind: 'running', ...run },
          ...(live.job ? { job: live.job } : {}),
          next: { kind: 'running', step, command: STATUS },
        },
        [remediation('Check setup progress', STATUS)],
      )
    }
    // A job the last `kovo setup --json` call left running (the Windows sandbox job waits on the UAC dialog).
    const job = data.complete || state.restartPending ? null : stepJobStatus(home, state, data.next.step, ctx.now())
    if (job?.kind === 'running') {
      const next = { kind: 'running', step: data.next.step, command: STATUS }
      return emit('ok', job.message, { ...data, job: job.job, next }, [remediation('Check setup progress', STATUS)])
    }
    if (job?.kind === 'crashed') {
      // Nothing runs any more (e.g. after a restart): polling status would wait forever, so send the agent to setup.
      const next = { kind: 'run', step: data.next.step, command: STEP_COMMAND_RESUME }
      return emit('ok', job.message, { ...data, complete: false, job: job.job, next }, [
        remediation('Continue setup', STEP_COMMAND_RESUME),
      ])
    }
    if (isPassed(state.steps.start) && !state.restartPending) {
      const [health, labSettled] = await Promise.all([
        deps.checkHealth(ctx, localConnection(ctx, home)),
        labRecorded(state) ? deps.liveProof.holds(ctx, home, state.app.path) : true,
      ])
      const labDown = health.ok && !labSettled && (await labIsDown(ctx, home, state, deps))
      if (labDown) {
        const command = STEP_COMMAND_RESUME
        return emit(
          'ok',
          'The lab app is not running (for example after a restart). Run setup to restore it.',
          { ...data, complete: false, live: { kind: 'lab_down' }, next: { kind: 'run', step: 'lab_boot', command } },
          [remediation('Restore the lab and continue setup', command)],
        )
      }
      if (!health.ok) {
        const command = STEP_COMMAND_RESUME
        const vm = await deps.vmState(ctx, home)
        const where = vm === null || vm === 'running' ? '' : ` The Kovo VM is ${vm}; setup starts it.`
        return emit(
          'ok',
          `Kovo is not running (for example after a restart). Run setup to start it again.${where}`,
          {
            ...data,
            complete: false,
            live: vm === null ? { kind: 'down' } : { kind: 'down', vm },
            next: { kind: 'run', step: 'start', command },
          },
          [remediation('Start Kovo again and continue setup', command)],
        )
      }
    }
    const message = data.complete
      ? 'Kovo setup is complete.'
      : (data.next.reason ?? `Next setup step: ${data.next.step}.`)
    if (state.restartPending) {
      // A sign-in front-loaded before the restart that failed leads, with its fixes before the restart choices.
      const restart = restartStatusWithSignIn(state, message, restartChoices)
      const signIn = waitingRestartSignIn(home, state, ctx.now())
      if (signIn.kind === 'none') return emit('ok', restart.message, data, restart.fixes)
      return emit('ok', `${signIn.reason} ${restart.message}`, { ...data, signInUrl: signIn.url }, restart.fixes)
    }
    const fixes = data.complete
        ? skippedFixes(state)
        : data.next.kind === 'failed'
          ? data.next.remediation
          : [remediation('Continue setup', data.next.command), ...skippedFixes(state)]
    return emit('ok', message, data, fixes)
  })
}

export async function cmdLabBoot(ctx, flags, overrides = {}) {
  return onboardingCommand(ctx, flags, 'lab boot', async plainEmit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(ctx)
    const state = loadSetupState(home, ctx.now())
    const lab = await resolveLabRepo(ctx, flags, deps, state)
    const { repo, selectedRepo } = lab
    const emit = labScopedEmit(plainEmit, lab)
    const port = flags.port === undefined ? null : Number(flags.port)
    if (port !== null && !(/^\d+$/.test(flags.port) && port >= 1 && port <= 65535))
      throw new CliError('--port must be a TCP port between 1 and 65535.', { exitCode: 8 })
    if (flags.plan) {
      const plan = planLab(repo, flags.service, port)
      saveLabEntry(home, labProjectName(repo), plan)
      const message = `Kovo will open the lab at ${plan.origin}. Nothing was started; later boots test this service and port. ` +
        "Set the app's own public URL variables to it in the lab file, then boot."
      const command = `${LAB_BOOT} --service ${plan.service} --port ${plan.port}`
      return emit('ok', message, plan, [remediation('Boot the lab once the lab file is written', command)])
    }

    const deadline = ctx.now() + JOB_WAIT_MS
    // A poll of a boot under way keeps its source: the repo is copied (into the WSL distro) only when a boot starts.
    const live = liveLabBoot(home, repo, ctx.now())
    const source = live?.source ?? (await labSource(ctx, deps, deps.runtime(ctx, false), repo))
    if (source.kind === 'blocked')
      return emit('error', redactText(source.reason), {}, normalizeRemediation(source.remediation))
    const composeFile = flags['compose-file'] ?? LAB_COMPOSE_FILE
    // In a terminal, vendor questions are asked here before the boot; an agent gets them in the envelope.
    if (!flags.json && (overrides.interactive ?? Boolean(process.stdin.isTTY && process.stderr.isTTY)))
      await deps.askLabVendors(repo)
    const projectId = labProjectId(state, repo)
    const task = live?.task ?? {
      kind: 'lab_boot', repo, labRoot: source.path, source: source.kind, composeFile,
      service: flags.service ?? null, port, projectId, learnBuildHosts: flags['learn-build-hosts'] ?? false,
    }
    // Boots take minutes: the boot runs in the per-lab background job (shared with setup) and this call polls it.
    const poll = await pollLabTask(ctx, home, task, deps, deadline, 'agent')
    if (poll.kind === 'running') {
      return emit(
        'ok',
        `Lab boot in progress: ${progressText(poll.progress)}. Check again in about 30 seconds.`,
        { job: runningJobData(poll), source },
        [remediation('Check the lab boot again', LAB_BOOT)],
      )
    }
    const finished = poll.kind === 'finished' ? poll.result : { kind: 'error', reason: poll.reason, fixes: [] }
    // Option commands in data.vendorQuestions keep `--repo`, like the remediation commands.
    const result =
      finished.kind === 'vendor_choice' ? { ...finished, questions: scopeVendorQuestions(lab, finished.questions) } : finished
    const data = { ...labData(result), source }
    const outcome = labOutcome(result, data)
    if (selectedRepo === repo && nextStep(state) === 'lab_boot')
      await runStep(home, 'lab_boot', () => outcome, ctx.now)
    if (result.kind === 'needs_human' || result.kind === 'vendor_choice')
      return emit('needs_human', result.reason, data, outcome.fixes)
    if (result.kind === 'lab_file_missing') return emit('lab_file_needed', outcome.reason, data, outcome.fixes)
    if (result.kind === 'failed' || result.kind === 'error') {
      if (!flags.json)
        for (const entry of data.logs)
          for (const line of entry.lines) ctx.err(`  ${entry.name}: ${line}`)
      return emit('lab_boot_failed', outcome.reason, data, outcome.remediation)
    }
    const opened =
      result.hostPorts.kind === 'ports'
        ? result.hostPorts.ports.flatMap(p => (p.kind === 'forwarded' || p.kind === 'published' ? [p] : []))
        : []
    const local = opened.length ? ` Open it on this computer at ${opened.map(p => p.url).join(', ')}.` : ''
    const vendors = result.vendors.map(v => ` ${v.note}.`).join('')
    const routes = result.vendors.flatMap(v => v.routes)
    const routed = routes.length ? ` Routed inside the lab: ${routes.join(', ')}.` : ''
    const notes = `${local}${vendors}${routed}${buildHostsNote(result.buildHosts)}${commitOfferText(labCommitOffer(repo))}`
    return emit('ok', `The lab is healthy and Kovo reaches it at ${data.origin}.${notes}`, data, [
      remediation('Continue setup'),
    ])
  })
}

export async function cmdLabDown(ctx, flags, overrides = {}) {
  return onboardingCommand(ctx, flags, 'lab down', async plainEmit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(ctx)
    const lab = await resolveLabRepo(ctx, flags, deps, loadSetupState(home, ctx.now()))
    const { repo } = lab
    const emit = labScopedEmit(plainEmit, lab)
    const project = labProjectName(repo)
    const retry = [remediation('Retry removing the lab', flags.purge ? 'kovo lab down --purge --json' : 'kovo lab down --json')]
    // A boot or restore under way holds the lab (its background job): stop it before removing what it is using.
    const stop = await deps.stopLabJob(home, repo)
    if (stop.kind === 'failed') return emit('error', stop.reason, {}, retry)
    const result = await deps.labDown(deps.labEngine(ctx, home), home, project)
    if (result.kind === 'failed') return emit('error', redactText(result.reason), result, retry)
    const stopped =
      stop.kind === 'stopped'
        ? `Stopped the lab ${stop.task === 'lab_boot' ? 'boot' : 'restore'} that was under way (it was ${stop.was}). `
        : ''
    const removed = result.removed.length
      ? `Removed the lab (${result.removed.join(', ')}).`
      : stopped === '' ? 'No lab was running for this app.' : 'It had started no lab containers yet.'
    const message = `${stopped}${removed}`
    if (!flags.purge) return emit('ok', message, result)
    // The keys of the Clerk development app Kovo created for the lab (`lab-clerk.mjs`); a plain down keeps them for reuse.
    const purged = purgeLabClerk(home, project)
      ? ' Deleted the keys of the Clerk development app Kovo created for this lab (the unclaimed app stays at Clerk, unused).'
      : ''
    return emit('ok', `${message}${purged}`, result)
  })
}
