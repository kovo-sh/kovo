// Resumable onboarding. The state file contains progress only. A Windows sign-in staged for reboot is DPAPI-encrypted.
import { rmSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { createInterface } from 'node:readline/promises'
import { resolve } from 'node:path'
import { AGENT_EXIT_CODES, AGENT_SCHEMA_VERSION, emitAgentEnvelope } from './agent-envelope.mjs'
import { JOB_STARTING } from './background-job.mjs'
import { gitTopLevel, listCandidates, resolveChoice } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { labDown, labProjectName, LAB_COMPOSE_FILE } from './lab-boot.mjs'
import { connectOpenRouter, prepareOpenRouter, saveOpenRouter } from './openrouter-auth.mjs'
import {
  browserSignIn,
  pendingKeyFile,
  readStagedModel,
  recordListenerFailure,
  stageModel,
  stopSignInListener,
} from './openrouter-signin.mjs'
import { startImagePrefetch } from './image-prefetch.mjs'
import { creditWarning, recheckModelCredit, testModelProfile, withCreditWarning } from './model-credit.mjs'
import { hostPreflightContext, preflight } from './preflight.mjs'
import { mintPairingLink, resolveHome } from './rpc.mjs'
import { runWindowsPowerShell, runtimeCommandContext } from './runtime/index.mjs'
import * as windows from './runtime/windows.mjs'
import {
  advance,
  applyOutcome,
  isPassed,
  labProjectId,
  loadSetupState,
  modelKeyChoice,
  nextStep,
  reset,
  runStep,
  saveSetupState,
  SETUP_STEPS,
  statusData,
} from './setup-state.mjs'
import { assertSameApp, probeRunningApp, registerRunningApp } from './setup-app.mjs'
import { acquireSetupLock, activeSetupRun } from './setup-lock.mjs'
import { readyReport } from './setup-ready.mjs'
import { chooseLinuxRuntime, runtimeChoiceDeps, runtimeFlag, withNote } from './setup-runtime.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { restartStatusWithSignIn, settleSkippedSignIn } from './signin-failure.mjs'
import {
  handleRestart,
  labSource,
  notifyStopped,
  presentWindowsDashboard,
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
  modelOutcome,
  needsHuman,
  normalizeRemediation,
  remediation,
  runtimeOutcome,
  withJsonFlag,
} from './setup-recovery.mjs'
import {
  emitRunning,
  installRuntimeJob,
  jobDeps,
  JOB_WAIT_MS,
  LAB_BOOT,
  labData,
  labOutcome,
  pollTask,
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
import { CliError } from './util.mjs'
import { uninstallLocal } from './uninstall.mjs'

const STEP_COMMAND_RESUME = 'kovo setup --json'
const STATUS = 'kovo status --json'
const progress = {
  preflight: 'Checking this computer (about 5 seconds)',
  runtime: 'Preparing the sandbox (a few seconds to several minutes)',
  start: 'Starting Kovo (about 5 minutes the first time, mostly loading the images; faster later)',
  model_key: 'Connecting OpenRouter (sign-in continues in the browser)',
  app: 'Choosing the app (about a minute, plus time to clone if needed)',
  lab_boot: 'Starting the app in the lab (typically a few minutes)',
  ready: 'Preparing the dashboard (a few seconds)',
}
/** @typedef {keyof typeof AGENT_EXIT_CODES} Status */
/** @typedef {import('./setup-state.mjs').SetupApp} SetupApp */

/** The same one-line wire envelope is used by the package and the server CLI. */
function emitOnboarding(
  ctx,
  flags,
  command,
  started,
  status,
  message,
  data = {},
  fixes = [],
  warnings = [],
) {
  const exitCode = AGENT_EXIT_CODES[status]
  if (flags.json) {
    return emitAgentEnvelope(
      {
        schemaVersion: AGENT_SCHEMA_VERSION,
        command,
        status,
        exitCode,
        data: { ...data, message },
        warnings,
        // An agent that called with --json runs the next command the same way.
        remediation: fixes.map(({ text, command }) => ({
          code: 'next_step',
          message: text,
          command: withJsonFlag(command),
        })),
        telemetry: {
          durationMs: Math.max(0, Math.floor(ctx.now() - started)),
          runId: data.runId ?? null,
        },
      },
      { write: ctx.write },
    )
  }
  const print = status === 'ok' ? ctx.out : ctx.err
  print(message)
  for (const item of fixes) print(`  ${item.text}${item.command ? ` (${item.command})` : ''}`)
  return exitCode
}

/** Run onboarding command handlers through the same error and JSON envelope policy. */
export async function onboardingCommand(ctx, flags, command, run) {
  const started = ctx.now()
  const emit = (...args) => emitOnboarding(ctx, flags, command, started, ...args)
  try {
    return await run(emit)
  } catch (error) {
    const status = error?.exitCode === 8 ? 'usage' : error?.exitCode === 4 ? 'env_missing' : 'error'
    const hint = error?.hint
    return emit(
      status,
      redactText(error?.message ?? error),
      {},
      hint
        ? [remediation(redactText(hint), hint === 'kovo setup --reset --json' ? hint : null)]
        : [],
    )
  }
}

async function ask(question) {
  const rl = createInterface({ input: process.stdin, output: process.stderr })
  const abort = new AbortController()
  rl.once('close', () => abort.abort())
  try {
    return (await rl.question(question, { signal: abort.signal })).trim()
  } catch (error) {
    if (error.name === 'AbortError' || error.code === 'ERR_USE_AFTER_CLOSE') return ''
    throw error
  } finally {
    rl.close()
  }
}

async function openBrowser(ctx, url) {
  if (ctx.platform === 'win32') {
    const result = await windows.openDashboard(runtimeCommandContext(ctx), url)
    if (result.kind === 'opened') return
    throw new Error('Windows could not open the default browser.')
  }
  const result = await ctx.runner(ctx.platform === 'darwin' ? 'open' : 'xdg-open', [url], {
    env: ctx.env,
  })
  if (result.code !== 0) throw new Error('Could not open the default browser.')
}

async function presentDashboard(ctx, home, url, restartChoice, deps) {
  if (ctx.platform === 'win32') return presentWindowsDashboard(ctx, deps, url, restartChoice)
  // A direct OS launcher open is a user-typed navigation (`Sec-Fetch-Site: none`), which every server image accepts.
  // Accepted trade-off: the single-use URL sits on the launcher argv for about a second; it is never printed.
  const link = new URL(url)
  if (link.protocol !== 'http:' && link.protocol !== 'https:')
    throw new CliError('Invalid dashboard sign-in link.')
  await openBrowser(ctx, link.href)
  return true
}

/**
 * Windows' boot counter (incremented once per boot, readable without admin). Unlike `LastBootUpTime`, which is
 * derived from the wall clock and moves when the clock is changed, it changes only when Windows actually restarts.
 */
const BOOT_ID_KEY = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters'
async function bootId(ctx) {
  const res = await runWindowsPowerShell(ctx, `(Get-ItemProperty -LiteralPath '${BOOT_ID_KEY}' -Name BootId).BootId`)
  if (res.code !== 0 || !/^\d+$/.test(res.stdout.trim()))
    throw new CliError('Could not read the Windows boot id.')
  return `boot-${res.stdout.trim()}`
}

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
 * @returns {Promise<{kind:'selected', app:SetupApp} | {kind:'needs_human', reason:string, fixes:object[], candidates:object[]}>}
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
  if (!choice && interactive) {
    const options = current
      ? '1. This repo\n2. Folder\n3. GitHub repository\n4. Running URL'
      : '2. Folder\n3. GitHub repository\n4. Running URL'
    const answer = await deps.ask(
      `Which app should Kovo test?${current ? ` Current repo: ${current.pick.name}.` : ''}\n${options}\n> `,
    )
    if (answer === '1' && current) choice = { kind: 'current' }
    if (answer === '2') choice = { kind: 'folder', path: await deps.ask('App folder: ') }
    if (answer === '3') choice = { kind: 'github', url: await deps.ask('GitHub repository URL: ') }
    if (answer === '4') choice = { kind: 'running_url', url: await deps.ask('Running app URL: ') }
  }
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
  return { kind: 'selected', app }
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
  gitTopLevel,
  labDown,
  mintPairingLink,
  openBrowser,
  presentDashboard,
  bootId,
  ask,
  restartNow: ctx => windows.restartNow(runtimeCommandContext(ctx), { consent: true }),
  stopSignInListener,
  recordListenerFailure,
  pickApp,
  probeRunningApp,
  registerRunningApp,
  startImagePrefetch,
  notify: (ctx, title, body, url) => windows.notify(runtimeCommandContext(ctx), title, body, url),
  openDashboard: (ctx, url) => windows.openDashboard(runtimeCommandContext(ctx), url),
  unregisterResumeTask: ctx => windows.unregisterResumeTask(runtimeCommandContext(ctx)),
  importRepo: (ctx, repo) => windows.importRepo(winCtx(ctx), repo),
}

/** @param {object} overrides setup port overrides for hermetic flow tests */
export async function cmdSetup(ctx, flags, overrides = {}) {
  // The window surface never depends on a TTY; its final lines share the window's margin.
  const windowed = setupSurface(ctx, flags, false).kind === 'resume_window'
  return onboardingCommand(windowed ? windowOutput(ctx, process.stderr.columns ?? null) : ctx, flags, 'setup', async emit => {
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
    if (flags['skip-model-key'] && (flags['key-stdin'] || flags['model-key']))
      throw new CliError('Choose either --skip-model-key or a way to add the key.', { exitCode: 8 })
    const lock = acquireSetupLock(home, ctx.now())
    if (lock.kind === 'busy') {
      const { pid, step, startedAt } = lock.owner
      return emit(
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
      if (interactive) ctx.err(`[kovo] ${progress[step]}`)
      // The window re-polls a running job: print each step line once.
      if (window && shown !== step) ctx.err(windowProgressLine(SETUP_STEPS, step, progress[step]))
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
        code = await runSetup(ctx, flags, deps, home, interactive, show, withCreditWarning(recordEmit, home, () => ctx.now()))
      } while (window && stop?.data?.next?.kind === 'running')
      if (window && stop) await notifyStopped(ctx, deps, stop)
      return code
    } catch (error) {
      if (window) await notifyStopped(ctx, deps, { status: 'error', message: String(error?.message ?? error), data: {} })
      throw error
    } finally {
      lock.release()
    }
  })
}

async function runSetup(ctx, flags, deps, home, interactive, show, recordEmit) {
  const deadline = ctx.now() + JOB_WAIT_MS
  if (flags.reset) {
    reset(home, ctx.now())
    rmSync(pendingKeyFile(home), { force: true })
    deps.stopSignInListener(home)
  }

  let state = loadSetupState(home, ctx.now())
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
  const emit = withNote(recordEmit, chosen.note)
  const requestedApp = explicitApp(flags)
  if (requestedApp !== undefined && isPassed(state.steps.app) && state.app !== null)
    await assertSameApp(ctx, requestedApp, state.app, deps.gitTopLevel)
  if ((flags['restart-now'] || flags['restart-later']) && !state.restartPending) {
    throw new CliError('Kovo is not waiting for a Windows restart.', { exitCode: 8 })
  }
  const runtime = deps.runtime(ctx, interactive)
  if (state.restartPending && state.restart?.bootId === (await deps.bootId(ctx))) {
    return handleRestart(ctx, flags, deps, runtime, state, home, interactive, show, emit)
  }
  if (state.restartPending && state.restart?.choice === 'pending') {
    state = { ...state, restart: { ...state.restart, choice: 'later' } }
    saveSetupState(home, state)
  }
  const local = { ...ctx, env: { ...ctx.env, KOVO_HOME: home } }
  // A revival that runs a step's job shows that step, like the step machine below does.
  const announce = step => show(step, true)
  const live = await reviveStack(local, home, state, deps, deadline, announce)
  if (live.kind !== 'live') return emitStart(emit, state, 'start', live)
  state = (await recheckModelCredit(ctx, home, state, deps.testModel)).state
  const lab = await reviveOrRebootLab(ctx, local, home, state, deps, runtime, deadline, announce)
  if (lab.kind !== 'live') return emitLabRevival(emit, state, lab)
  const finishSkipped = flags['model-key'] || flags['key-stdin']
  // A skipped key, or a saved one without credit (a new sign-in can pick a higher per-key limit).
  if (finishSkipped && (state.steps.model_key.status === 'skipped' || creditWarning(state) !== null)) {
    show('model_key', true)
    const outcome = modelOutcome(await connectModel(ctx, home, flags, deps), liveSignInUrl(ctx, home, flags))
    // A redo only records success: the skipped record keeps later steps valid until the key is saved.
    if (outcome.kind !== 'done')
      return emit(
        outcome.kind === 'needs_human' ? 'needs_human' : 'error',
        outcome.reason,
        { ...statusData(state), ...outcome.data },
        outcome.fixes ?? outcome.remediation,
      )
    state = advance(home, 'model_key', outcome, ctx.now())
  }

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
        const job = ctx.platform === 'win32' || ctx.platform === 'linux' ? await installRuntimeJob(local, home, deps, deadline) : null
        if (job?.kind === 'running') return emitRunning(emit, state, step, job.poll)
        const result = job ? job.result : await runtime.install()
        outcome = runtimeOutcome(result)
        if (!job && result.kind === 'ready') local.stackRuntime = result
        if (outcome.kind === 'restart_required') {
          const bootId = await deps.bootId(ctx)
          state = {
            ...applyOutcome(state, step, outcome, ctx.now()),
            restart: { bootId, choice: 'pending' },
          }
          saveSetupState(home, state)
          appendSetupLog(home, `step=runtime outcome=restart_required ms=${Math.max(0, Math.floor(ctx.now() - stepStarted))}`)
          return handleRestart(ctx, flags, deps, runtime, state, home, interactive, show, emit)
        }
        break
      }
      case 'start': {
        // Starting Kovo can take minutes: it runs in a background job and this call reports progress.
        const started = startRevival(await pollTask(local, home, { kind: 'start' }, deps, deadline))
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
          ? { kind: 'selected', app: state.app }
          : await pickApp(local, flags, deps, interactive)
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
        const source = await labSource(ctx, deps, runtime, state.app.path)
        if (source.kind === 'blocked') {
          outcome = failed(redactText(source.reason), [remediation('Retry the lab boot', LAB_BOOT)])
          break
        }
        const repo = state.app.path
        const projectId = labProjectId(state, repo)
        const task = { kind: 'lab_boot', repo, labRoot: source.path, source: source.kind, composeFile: LAB_COMPOSE_FILE, projectId }
        const poll = await pollTask(local, home, { ...task, service: null, port: null }, deps, deadline)
        if (poll.kind === 'running') return emitRunning(emit, state, step, poll)
        const result = poll.kind === 'finished' ? poll.result : { kind: 'error', reason: poll.reason }
        outcome = labOutcome(result, { ...labData(result), source })
        break
      }
      case 'ready': {
        const conn = localConnection(ctx, home)
        const pairing = await deps.mintPairingLink(ctx, conn)
        let delivered = false
        try {
          delivered = await deps.presentDashboard(ctx, home, pairing.url, state.restart?.choice, deps)
        } catch (error) {
          ctx.err(`[kovo] Could not open the dashboard: ${redactText(error.message ?? error)}`)
        }
        // Setup is finished: the logon task that resumes it after a restart has done its job.
        if (ctx.platform === 'win32') await deps.unregisterResumeTask(ctx)
        outcome = completed({ dashboardUrl: conn.origin, delivered })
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
      continue
    }
    const status =
      outcome.kind === 'needs_human'
        ? 'needs_human'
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
    const after = await reviveOrRebootLab(ctx, local, home, state, deps, runtime, deadline, announce)
    if (after.kind !== 'live') return emitLabRevival(emit, state, after)
  }
  // A revive that ends ready records a fresh `ready`: the window a failed revive left open closes on that signal.
  if (revivedOnly) state = advance(home, 'ready', completed(state.steps.ready.details), ctx.now())
  const ready = state.steps.ready.details
  const report = await readyReport(ctx, ready, () => deps.mintPairingLink(ctx, localConnection(ctx, home)))
  return emit('ok', report.message, { ...statusData(state), ...ready, ...report.data }, [
    ...report.fixes,
    ...skippedFixes(state),
  ])
}

/** A lab revival that did not end live. @param {Exclude<import('./setup-jobs.mjs').LabRevival, { kind: 'live' | 'unrecorded' }>} lab */
function emitLabRevival(emit, state, lab) {
  if (lab.kind === 'running') return emitRunning(emit, state, 'lab_boot', lab.poll)
  if (lab.kind !== 'failed') throw new CliError('Unexpected lab revival result.')
  const data = { ...statusData(state), ...labData(lab.result), restored: false }
  const hint = lab.result.kind === 'failed' ? lab.result.hint : 'reason' in lab.result ? lab.result.reason : ''
  return emit('lab_boot_failed', `The lab stopped (for example after a restart) and Kovo could not restore it. ${hint}`, data, [
    remediation('Boot the lab again', LAB_BOOT),
  ])
}

/** True when setup booted a lab that no longer answers from Kovo's network, or that Kovo has no record of. */
async function labIsDown(ctx, home, state, deps) {
  if (!isPassed(state.steps.lab_boot) || !state.app || state.app.kind === 'url') return false
  const deadline = ctx.now() + JOB_WAIT_MS
  return (await deps.labLive(ctx, deps.labEngine(ctx, home), home, state.app.path, deadline)).kind !== 'live'
}

/**
 * Restore a booted lab that went down; boot it again (reusing setup's project) when Kovo has no record of it.
 * @returns {Promise<Exclude<import('./setup-jobs.mjs').LabRevival, { kind: 'unrecorded' }>>}
 */
async function reviveOrRebootLab(ctx, local, home, state, deps, runtime, deadline, announce) {
  const lab = await reviveLab(local, home, state, deps, deadline, announce)
  if (lab.kind !== 'unrecorded') return lab
  const repo = state.app.path
  const source = await labSource(ctx, deps, runtime, repo)
  if (source.kind === 'blocked') return { kind: 'failed', result: { kind: 'error', reason: redactText(source.reason) } }
  const projectId = labProjectId(state, repo)
  const task = {
    kind: 'lab_boot', repo, labRoot: source.path, source: source.kind, composeFile: LAB_COMPOSE_FILE,
    service: null, port: null, projectId,
  }
  return rebootLab(local, home, task, deps, deadline, announce)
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
    const emit = withCreditWarning(plainEmit, home, () => ctx.now())
    const run = activeSetupRun(home)
    // A finished background sign-in that failed is reported (and recorded) at once; no listener is started.
    const onDisk = loadSetupState(home, ctx.now())
    const loaded = run ? onDisk : (await recheckModelCredit(ctx, home, onDisk, deps.testModel)).state
    const state = (run ? null : deps.recordListenerFailure(home, ctx.now())) ?? loaded
    const data = statusData(state)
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
      const health = await deps.checkHealth(ctx, localConnection(ctx, home))
      const labDown = health.ok && (await labIsDown(ctx, home, state, deps))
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

/** The lab's repo: `--repo`, else the app setup selected, else the current git repository. */
async function labRepo(ctx, flags, deps, state) {
  const selectedRepo = state.app && state.app.kind !== 'url' ? state.app.path : null
  const repo = flags.repo ?? selectedRepo ?? (await deps.gitTopLevel(ctx))
  if (!repo)
    throw new CliError('Choose a local app with kovo setup or pass --repo.', { exitCode: 8 })
  return { repo: resolve(ctx.cwd, repo), selectedRepo }
}

export async function cmdLabBoot(ctx, flags, overrides = {}) {
  return onboardingCommand(ctx, flags, 'lab boot', async emit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(ctx)
    const state = loadSetupState(home, ctx.now())
    const { repo, selectedRepo } = await labRepo(ctx, flags, deps, state)
    const port = flags.port === undefined ? null : Number(flags.port)
    if (port !== null && !(/^\d+$/.test(flags.port) && port >= 1 && port <= 65535))
      throw new CliError('--port must be a TCP port between 1 and 65535.', { exitCode: 8 })

    const deadline = ctx.now() + JOB_WAIT_MS
    const source = await labSource(ctx, deps, deps.runtime(ctx, false), repo)
    if (source.kind === 'blocked')
      return emit('error', redactText(source.reason), {}, normalizeRemediation(source.remediation))
    const composeFile = flags['compose-file'] ?? LAB_COMPOSE_FILE
    const projectId = labProjectId(state, repo)
    const task = {
      kind: 'lab_boot', repo, labRoot: source.path, source: source.kind, composeFile,
      service: flags.service ?? null, port, projectId,
    }
    // Boots take minutes: the boot runs in the per-lab background job (shared with setup) and this call polls it.
    const poll = await pollTask(ctx, home, task, deps, deadline)
    if (poll.kind === 'running') {
      return emit(
        'ok',
        `Lab boot in progress: ${progressText(poll.progress)}. Run \`${LAB_BOOT}\` again in about 30 seconds.`,
        { job: runningJobData(poll), source },
        [remediation('Check the lab boot again', LAB_BOOT)],
      )
    }
    const result = poll.kind === 'finished' ? poll.result : { kind: 'error', reason: poll.reason }
    const data = { ...labData(result), source }
    const outcome = labOutcome(result, data)
    if (selectedRepo === repo && nextStep(state) === 'lab_boot')
      await runStep(home, 'lab_boot', () => outcome, ctx.now)
    if (result.kind === 'needs_human')
      return emit('needs_human', result.reason, data, outcome.fixes)
    if (result.kind === 'failed' || result.kind === 'error') {
      if (!flags.json)
        for (const entry of data.logs)
          for (const line of entry.lines) ctx.err(`  ${entry.name}: ${line}`)
      return emit('lab_boot_failed', outcome.reason, data, outcome.remediation)
    }
    const opened = result.hostPorts.kind === 'ports' ? result.hostPorts.ports.filter(p => p.kind === 'forwarded') : []
    const local = opened.length ? ` Open it on this computer at ${opened.map(p => p.url).join(', ')}.` : ''
    return emit('ok', `The lab is healthy and Kovo reaches it at ${data.origin}.${local}`, data, [
      remediation('Continue setup'),
    ])
  })
}

export async function cmdLabDown(ctx, flags, overrides = {}) {
  return onboardingCommand(ctx, flags, 'lab down', async emit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(ctx)
    const { repo } = await labRepo(ctx, flags, deps, loadSetupState(home, ctx.now()))
    const result = await deps.labDown(deps.labEngine(ctx, home), home, labProjectName(repo))
    if (result.kind === 'failed')
      return emit('error', redactText(result.reason), result, [
        remediation('Retry removing the lab', 'kovo lab down --json'),
      ])
    const message = result.removed.length
      ? `Removed the lab (${result.removed.join(', ')}).`
      : 'No lab was running for this app.'
    return emit('ok', message, result)
  })
}

export async function cmdUninstall(ctx, flags) {
  return onboardingCommand(ctx, flags, 'uninstall', async emit => {
    const home = resolveHome(ctx)
    const { result, preserveRuntime } = await uninstallLocal(ctx, home, Boolean(flags.purge))
    if (result.kind === 'uninstalled') {
      // A future reinstall must start the stopped stack again.
      if (!flags.purge) {
        reset(home, ctx.now())
        rmSync(pendingKeyFile(home), { force: true })
      }
      const message = preserveRuntime
        ? 'Kovo was uninstalled. Its managed sandbox was kept with your data.'
        : 'Kovo was uninstalled.'
      return emit('ok', message, result)
    }
    if (result.kind === 'needs_root') {
      const message =
        'Kovo was removed. A few system files it added need your password to remove: run the command below.'
      return emit('needs_human', message, result, normalizeRemediation(result.remediation))
    }
    return emit(
      'error',
      result.kind === 'blocked' ? redactText(result.reason) : 'Some uninstall steps failed.',
      result,
      normalizeRemediation(result.remediation),
    )
  })
}
