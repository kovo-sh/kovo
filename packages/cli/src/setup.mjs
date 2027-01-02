// Resumable onboarding. The state file contains progress only: a key that waits for the Kovo server has its own (`pendingKeyFile`).
import { rmSync } from 'node:fs'
import { agentExitCode } from './agent-envelope.mjs'
import { redactText } from './fix-prompt.mjs'
import { forgetKeyRefusal, noteKeyRefusal, withOpenRefusal } from './key-refusal.mjs'
import { buildHostsNote } from './lab-build-hosts.mjs'
import { forgottenUsersNow } from './lab-clerk-events.mjs'
import { databaseNote } from './lab-database.mjs'
import { withCrlfWarning } from './line-endings.mjs'
import { keyPlace, keyReceived, keyReceivedText, noteKeyWord, withReceivedKey } from './model-key-state.mjs'
import {
  aKey, askedPlace, placeOfCall, samePlace, wantedPlace, withAskedPlace, withoutAnyWish,
} from './model-providers.mjs'
import { dropPendingKey, movePendingKey, pendingKeyFile, pendingKeyRecord, signInNow } from './openrouter-signin.mjs'
import { withInstallBehind } from './install-behind.mjs'
import { withCreditWarning } from './model-credit.mjs'
import { recheckModel } from './model-recheck.mjs'
import { resolveHome } from './rpc.mjs'
import {
  advance,
  agentDriven,
  applyOutcome,
  initialSetupState,
  isPassed,
  loadSetupState,
  modelKeyChoice,
  nextStep,
  recordDriver,
  saveSetupState,
  SETUP_STEPS,
  statusData,
  STEP_COMMANDS,
  stoppedData,
  withNewId,
  withOtherApp,
} from './setup-state.mjs'
import { appPlaceRefusal, changeApp, stopLeftLabs } from './setup-app.mjs'
import { labsNowWarnings, lookOf, setupLabs } from './lab-now.mjs'
import { settleBefore } from './nested-labs.mjs'
import { hasLeft } from './lab-folders.mjs'
import { tellLabNews } from './lab-news.mjs'
import { holdOldLabs, labsOffWarnings, oldLabs, refuseThroughLink } from './lab-without-record.mjs'
import { appRepo as folderOfApp, onRunning } from './setup-job-poll.mjs'
import { askToStartLab, labStopped, labStoppedAnswer } from './setup-lab-stopped.mjs'
import { confirm } from './setup-host.mjs'
import { recordLabBoot } from './lab-boot-consent.mjs'
import { labRecorded, labRevival, setupLabBoot } from './setup-revival.mjs'
import { pickNamedApp } from './named-app.mjs'
import { acquireSetupLock } from './setup-lock.mjs'
import {
  askSignInCode, checkCodeFlags, hasKey, KEY_IN_PLACE_OF_CODE, looksLikeKey, submitSignInCode, withCodeNews,
} from './signin-code.mjs'
import { commitOfferText, labCommitOffer } from './lab-commit-offer.mjs'
import { readyReader, readyReport } from './setup-ready.mjs'
import {
  chooseLinuxRuntime, ENGINE_RESTARTED, limitsBeforeLab, runtimeFlag, scanWorkerOutcome, stopSandboxBeforeReset, withNote,
} from './setup-runtime.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { forgetGoneDocker, recoverSandbox } from './setup-sandbox-gone.mjs'
import { recordStartedStack } from './stack-fingerprint.mjs'
import { reusedDockerDown } from './sandbox-left.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { emitKeyPromptIssue, emitKeySaved, emitTypedKeyIssue, keyPromptMode } from './setup-key-prompt.mjs'
import {
  declineWaitingKey, emitRunningAndKey, keepGivenKey, keptKeyOutcome, keyAhead, keyStanding, lostKeyWarnings, modelKeyStep,
  settleRefusalForLater, settleRegionWish, wantsOtherKey,
} from './setup-kept-key.mjs'
import { proxyNote } from './preflight.mjs'
import { recordSignInFailure, settleSkippedSignIn } from './signin-failure.mjs'
import {
  chatIsBack,
  handleRestart,
  leaveAnswer,
  notifyStopped,
  setupSurface,
  stepNumber,
  WINDOW_MARGIN,
  windowOutput,
  withChat,
} from './setup-windows.mjs'
import { goesOnAfterUser } from './user-steps.mjs'
import {
  asksToSignIn, nextCallFlags, otherWays, personFix, personText, setUpByPerson, SIGN_IN_ENDED, signInOver, waitsForSignIn,
} from './setup-person.mjs'
import { shownSteps } from './setup-shown-steps.mjs'
import { screenOf, stepLines } from './terminal-progress.mjs'
import { goesOnText, inTerminal, labJobEnd, untilJobEnds } from './terminal-jobs.mjs'
import {
  completed,
  emitRuntimeIssue,
  failed,
  FINISH_MODEL_KEY,
  keyRedoData,
  localConnection,
  modelKeyProgress,
  needsHuman,
  normalizeRemediation,
  remediation,
  runtimeOutcome,
  skippedFixes,
  STEP_COMMAND_RESUME,
  WAIT_FIX,
} from './setup-recovery.mjs'
import { LAB_FILE_GONE, notCoveredNote } from './lab-boot-result.mjs'
import { olderFiles } from './lab-standing.mjs'
import { endStandstill } from './lab-standstill.mjs'
import { labFileOf, namedLabBoot } from './lab-state.mjs'
import { goneLabFileBoot, LAB_BOOT, labJobResult, setupRunsText } from './setup-job-report.mjs'
import {
  bootSource,
  bringStackUp,
  dropReadyOfDownLab,
  dropShownFailures,
  emitRunning,
  installRuntimeJob,
  JOB_WAIT_MS,
  labData,
  kovoFixes,
  labBootFixes,
  labHeld,
  labOutcome,
  labReturn,
  labWarnings,
  pollLabTask,
  reviveLab,
  reviveStack,
  settleJobs,
  settleOtherLabs,
  setupLabTask,
  startStoppedLabs,
  stepJobStatus,
  takeRestoreWarnings,
  yesFor,
} from './setup-jobs.mjs'
import { CliError, isQuestion } from './util.mjs'
import { chosenAppEmit } from './chosen-app-emit.mjs'
import { otherKovoWarnings } from './which-kovo.mjs'
import { explicitApp, setupDeps } from './setup-deps.mjs'

/** The guide gives an agent this sentence for the user (docs/llms-install/guide.md); whoever runs setup without one reads it here. */
const ADMIN_PROMPT = 'Windows may ask for admin permission once, to turn on WSL. Please click Yes within about 2 minutes; the ' +
  'dialog closes by itself after that.'
/** The options that say something about a key. Noted at the door of setup: the call can end long before it has its turn. */
const KEY_WORDS = ['key-stdin', 'key-prompt', 'model-key', 'found-key', 'skip-model-key', 'model-provider', 'browser-signin', 'reset']
/** @typedef {import('./agent-envelope.mjs').AgentStatus} Status */

/** @param {object} overrides setup port overrides for hermetic flow tests */
export async function cmdSetup(ctx, flags, overrides = {}) {
  // The window surface never depends on a TTY; its final lines share the window's margin.
  const windowed = setupSurface(ctx, flags, false).kind === 'resume_window'
  const inWindow = to => (windowed ? windowOutput(to, process.stderr.columns ?? null) : to)
  const base = ctx
  const answers = { ...inWindow(ctx) }
  return onboardingCommand(answers, flags, 'setup', async plainEmit => {
    const deps = { ...setupDeps, ...overrides }
    const surface = setupSurface(base, flags, inTerminal(overrides))
    const screen = surface.kind === 'agent' ? { kind: 'silent' } : (overrides.screen ?? screenOf(process.stderr, base))
    const steps = stepLines({
      screen,
      // A console gets whole lines from the step it shows; plain lines get the margin of the window like all others.
      print: screen.kind === 'console' ? base.err : inWindow(base).err,
      margin: windowed ? (screen.kind === 'console' ? WINDOW_MARGIN.repeat(2) : WINDOW_MARGIN) : '',
      now: base.now,
      every: overrides.every,
      goesOn: goesOnText('kovo setup'),
    })
    const home = resolveHome(ctx)
    /** Nobody but the person at this computer is there to call setup again. */
    const alone = () => surface.kind !== 'agent' && setUpByPerson(home, base.now())
    const note = screen.kind === 'console' ? steps.note : base.err
    ctx = {
      ...inWindow({ ...base, err: line => note(alone() ? personText(String(line)) : line) }),
      onJobProgress: job => shown.job(job),
    }
    // An answer can come while a step is still open: setup may wait for the sign-in it asks for.
    answers.err = ctx.err
    const { ask } = deps
    deps.ask = (...question) => steps.pausedFor(() => ask(...question))
    const { askLabVendors } = deps
    deps.askLabVendors = (...input) => steps.pausedFor(() => askLabVendors(...input))
    /** Where the key step has its key from, once it knows. @type {Parameters<typeof modelKeyProgress>[0]} */
    let keySource = 'browser'
    const shown = shownSteps({
      lines: steps,
      headOf: step => stepNumber(SETUP_STEPS, step),
      keyTitle: () => modelKeyProgress(keySource, keyPlace(home, loadSetupState(home, base.now()))),
      plainLine: (head, title) => (windowed ? `${WINDOW_MARGIN}${head} ${title}` : `[kovo] ${title}`),
      isOpen: step => !isPassed(loadSetupState(home, base.now()).steps[step]),
      now: base.now,
    })
    /** @type {{ code: string, message: string }[]} */
    let others = []
    const say = (status, message, data = {}, fixes = [], warnings = []) => {
      if (windowed) leaveAnswer(home, status)
      return plainEmit(status, message, data, fixes, [...warnings, ...others])
    }
    let emit = chosenAppEmit(withInstallBehind(say, ctx), ctx, deps, home)
    const interactive = surface.kind === 'terminal'
    const named = explicitApp(flags)
    runtimeFlag(ctx, flags)
    if (flags['key-stdin'] && process.stdin.isTTY)
      throw new CliError(
        'Pipe the key into --key-stdin, or type it with --key-prompt.',
        { exitCode: 8 },
      )
    if (flags['restart-now'] && flags['restart-later'])
      throw new CliError('Choose one restart option.', { exitCode: 8 })
    if (flags['skip-model-key'] && ['key-stdin', 'key-prompt', 'model-key', 'model-provider', 'model-region'].some(flag => flags[flag]))
      throw new CliError('Choose either --skip-model-key or a way to add the key.', { exitCode: 8 })
    if (flags['found-key'] !== undefined && !['yes', 'no'].includes(flags['found-key']))
      throw new CliError('--found-key takes yes or no.', { exitCode: 8 })
    if (flags['found-key'] !== undefined && (flags['skip-model-key'] || flags['key-stdin'] || flags['key-prompt']))
      throw new CliError('Choose either --found-key or another option for the key.', { exitCode: 8 })
    if (flags['key-prompt'] && flags['key-stdin'])
      throw new CliError('Choose either --key-prompt or --key-stdin.', { exitCode: 8 })
    checkCodeFlags(flags)
    /** The setup state with the provider that this call names. */
    const stateOfCall = () => {
      const state = flags.reset ? initialSetupState(ctx.now()) : loadSetupState(home, ctx.now())
      const place = askedPlace(flags, state)
      return place === null ? state : withAskedPlace(state, place)
    }
    // Before anything runs: an option that is wrong is said at once.
    if (flags['model-provider'] !== undefined || flags['model-region'] !== undefined) stateOfCall()
    const plainAnswer = emit
    /** What became of the code this call brought. @type {import('./signin-code.mjs').CodeEnd | null} */
    let codeEnd = null
    if (flags['signin-code'] !== undefined) {
      const code = flags['signin-code'].trim()
      if (looksLikeKey(code))
        return emit('needs_human', KEY_IN_PLACE_OF_CODE, {}, [remediation('Show the sign-in link again', STEP_COMMAND_RESUME)])
      // Without a turn at setup: another one can be at work, or wait for this very code.
      if (code !== '') codeEnd = await submitSignInCode(ctx, home, code)
      if (codeEnd !== null) emit = withCodeNews(emit, ctx, home, codeEnd)
      // The key step takes up what came of it, also once it has passed. From here on nothing holds the code.
      const isForStep = code === '' || codeEnd?.kind === 'key' || codeEnd?.kind === 'failed' || !hasKey(ctx, home)
      flags = { ...flags, 'signin-code': '', ...(isForStep ? { 'model-key': true } : {}) }
    }
    if (KEY_WORDS.some(flag => flags[flag] !== undefined)) noteKeyWord(home)
    if (flags['found-key'] === 'no') noteKeyRefusal(home, ctx.now())
    if (flags['found-key'] === 'yes') forgetKeyRefusal(home)
    /** Keep the key given to a call that ends here, without a turn at setup. @returns the answer when it was not kept, else null */
    const keepWithoutTurn = async () => {
      if (!flags['key-stdin']) return null
      const state = stateOfCall()
      const given = await keepGivenKey(ctx, home, state, flags, deps)
      // Not recorded: only the setup that has its turn writes the setup state.
      return given.kind === 'kept' ? null : emitTypedKeyIssue(ctx, emit, flags, home, state, given.outcome)
    }
    // The resume window goes on with what was chosen; its own folder says nothing.
    if (!windowed) {
      const state = flags.reset ? initialSetupState(ctx.now()) : loadSetupState(home, ctx.now())
      const refusal = await appPlaceRefusal(ctx, named, state, deps.gitTopLevel)
      if (refusal !== null) return (await keepWithoutTurn()) ?? emitRefusedApp(emit, state, refusal)
    }
    let typed = null
    if (flags['key-prompt']) {
      const place = placeOfCall(flags, stateOfCall())
      const got = await deps.promptKey(place)
      if (got.kind !== 'key') return emitKeyPromptIssue(ctx, emit, home, got, place)
      // From here on the typed key takes the exact `--key-stdin` path.
      typed = got.key
      const readStdin = async () => typed ?? ''
      flags = { ...flags, 'key-stdin': true }
      const { prepareOpenRouter: prepare } = deps
      deps.prepareOpenRouter = (c, options) => prepare(c, { ...options, readStdin })
    }
    others = await otherKovoWarnings(ctx)
    const lock = acquireSetupLock(home, ctx.now())
    if (lock.kind === 'busy') {
      const refused = await keepWithoutTurn()
      if (refused !== null) return refused
      const { pid, step, startedAt } = lock.owner
      const setupRun = { kind: 'already_running', pid, step, startedAt }
      if (flags['key-prompt']) {
        const state = loadSetupState(home, ctx.now())
        return emitKeySaved(emit, flags, home, state, { ...statusData(state, labReturn(ctx, home, state, ctx.now())), setupRun })
      }
      return withCreditWarning(emit, home, () => ctx.now())(
        'needs_human',
        setupRunsText(lock.owner, step ?? 'starting', { platform: ctx.platform, now: ctx.now() }),
        { setupRun },
        // The message names the wait; a person can also look how far it is.
        [{ ...WAIT_FIX, byHand: remediation('Check setup progress', 'kovo status --json') }],
      )
    }
    const window = surface.kind === 'resume_window'
    /** `print`: false for a step that is skipped or already answered (only steps that run are printed). `source`: of the key step. */
    const show = (step, print, source = keySource) => {
      keySource = source
      lock.setStep(step, base.now())
      // The window re-polls a running job: a step that is shown goes on.
      if (!print || !shown.show(step)) return
      if (interactive && step === 'runtime' && ctx.platform === 'win32') ctx.err(`[kovo] ${ADMIN_PROMPT}`)
    }
    let stop = null
    /** The last answer asks a person alone for the sign-in, which this call waits for. */
    let signIn = false
    /** The window and a person alone have no agent to call back: setup keeps polling a running job and prints its progress instead. */
    const goesOn = data => (window || alone()) && data?.next?.kind === 'running'
    /** What a person alone was asked for under the progress of a job, whose answers are not printed. @type {string | null} */
    let askedFor = null
    /** @param {{ reason: string, fixes: { text: string, command: string | null }[], data: Record<string, any> }} ask */
    const askMeanwhile = ({ reason, fixes, data }) => {
      const what = data.signInUrl ?? reason
      if (!(window || alone()) || what === askedFor) return
      askedFor = what
      const ways = otherWays(fixes, data).map(fix => personFix(fix.byHand ?? fix))
      ctx.err([reason, ...ways.map(({ text, command }) => `  ${text}${command ? ` (${command})` : ''}`)].join('\n'))
    }
    /** The key they were asked for is there. */
    const keyCame = () => {
      if (askedFor === null) return
      askedFor = null
      ctx.err(keyReceivedText(home))
    }
    /** `emit` plus what setup finds out only once: kept over the answers that are not printed, for the next one that is. */
    let withNews = emit
    const added = new Set()
    const addNews = (wrap, once = null) => {
      if (once !== null && added.has(once)) return
      added.add(once)
      withNews = wrap(withNews)
    }
    const recordEmit = (status, message, data = {}, fixes = [], ...rest) => {
      stop = { status, message, data }
      if (goesOn(data)) return agentExitCode('setup', status)
      signIn = alone() && asksToSignIn(home, stop)
      // They have that very link already.
      if (signIn && data.signInUrl === askedFor) return agentExitCode('setup', status)
      const say = withNews
      withNews = plainAnswer
      added.clear()
      if (signIn) return say(status, message, data, otherWays(fixes, data), ...rest)
      const end = stepEndOf(status, data)
      shown.end(end === 'agent' && alone() ? 'person' : end)
      return say(status, message, data, fixes, ...rest)
    }
    try {
      let call = flags
      const oneCall = async () => {
        stop = null
        signIn = false
        call = withOpenRefusal(home, call, ctx.now())
        const report = withCreditWarning(recordEmit, home, () => ctx.now())
        const lines = { show, over: shown.over, jobTook: shown.jobTook, addNews, askMeanwhile, keyCame, broughtCode: codeEnd !== null }
        const code = await runSetup(ctx, call, deps, home, surface.kind, lines, report)
        call = nextCallFlags(call)
        return code
      }
      for (;;) {
        const code = await untilJobEnds(oneCall, () => goesOn(stop?.data))
        if (window && stop) await notifyStopped(ctx, deps, stop, home)
        if (!signIn) return code
        ctx.err(waitsForSignIn(window))
        const open = signInNow(home, ctx.now())
        const asksCode = interactive && open?.kind === 'waiting' && open.way === 'code'
        const end = asksCode
          ? await steps.userTurn(() => steps.pausedFor(() => askSignInCode(ctx, home, deps.promptCode)))
          : (await steps.userTurn(() => signInOver(ctx, home))) ? 'over' : 'link_ended'
        // Saved only once Kovo runs, which can take minutes.
        if (asksCode && keyReceived(home)) {
          askedFor = null
          ctx.err(keyReceivedText(home))
        }
        if (end === 'over') continue
        shown.end('person')
        if (end === 'link_ended') ctx.err(SIGN_IN_ENDED)
        return code
      }
    } catch (error) {
      const status = isQuestion(error) ? 'needs_human' : 'error'
      shown.end(stepEndOf(status, {}))
      if (window) {
        leaveAnswer(home, status)
        await notifyStopped(ctx, deps, { status, message: String(error?.message ?? error), data: {} }, home)
      }
      throw error
    } finally {
      typed = null
      lock.release()
    }
  })
}

/** How the step that is shown ends with this answer. @returns {import('./terminal-progress.mjs').StepEnd} */
function stepEndOf(status, data) {
  if (data.next?.kind === 'running' && status === 'ok') return 'running'
  if (status === 'needs_human') return 'person'
  if (status === 'lab_file_needed') return 'agent'
  if (status !== 'ok') return 'failed'
  return data.complete === true ? 'done' : 'agent'
}

/**
 * @param {import('./setup-windows.mjs').SetupSurface['kind']} surface
 * @param {{ show: (step: import('./setup-state.mjs').SetupStep, print: boolean, source?: Parameters<typeof modelKeyProgress>[0]) => void,
 *   over: (step: import('./setup-state.mjs').SetupStep) => void, jobTook: (ms: number) => void, broughtCode: boolean,
 *   addNews: (wrap: (emit: Function) => Function, once?: string) => void, askMeanwhile: (ask: any) => void, keyCame: () => void }}
 *   lines the steps as the user sees them (`setup-shown-steps.mjs`);
 *   `addNews` wraps the next answer that is printed, which can be that of a later call. `once`: what of it one answer says once; `askMeanwhile`, `keyCame`: for a person alone,
 *   who sees no answer while a job is at work; `broughtCode`: this call came with a code, and the agent waits to hear what became of it
 */
async function runSetup(ctx, flags, deps, home, surface, lines, recordEmit) {
  const { show, over, addNews, askMeanwhile, keyCame } = lines
  const interactive = surface === 'terminal'
  let deadline = ctx.now() + JOB_WAIT_MS
  const dataOf = now => statusData(now, labReturn(ctx, home, now, ctx.now()))
  /** What a reset did with the sandbox it forgets. */
  let left = null
  if (flags.reset) {
    // While setup's apps are on record.
    oldLabs(ctx, home)
    left = await stopSandboxBeforeReset(ctx, flags, deps, home)
    if (left !== null) ctx.err(`[kovo] ${left}`)
    // What jobs have reported is about the setup before.
    saveSetupState(home, withNewId(initialSetupState(ctx.now())))
    // From the start: setup looks for a Docker again, which is also how the user moves Kovo to another one.
    recordStartedStack(home, null)
    if (left !== null) hasLeft(home)
    deps.stopSignInListener(home)
    rmSync(pendingKeyFile(home), { force: true })
  }

  let state = loadSetupState(home, ctx.now())
  // An agent's call marks setup agent-driven: a `--key-prompt` in the user's terminal then saves the key and stops.
  const driven = recordDriver(state, surface, ctx.now())
  if (driven !== state) saveSetupState(home, (state = driven))
  const asked = askedPlace(flags, state)
  if (asked !== null) {
    // A new wish: a key of that provider that was passed over before counts again.
    if (!samePlace(asked, wantedPlace(state))) state = { ...state, passedKeys: [] }
    saveSetupState(home, (state = withAskedPlace(state, asked)))
    movePendingKey(home, placeOfCall(flags, state))
  }
  if (flags['found-key'] === 'no') state = await declineWaitingKey(ctx, home, state, deps)
  // No agent has driven setup: a terminal `--key-prompt` goes on through the later steps like plain `kovo setup`.
  // Decided here, before a pending Windows restart is handled.
  const keyPrompt = keyPromptMode(flags, state, interactive)
  // Persist the model-key choice so a "Later" given before a Windows restart is honored after it.
  if (flags['skip-model-key']) {
    // A browser sign-in listener an earlier call started has no one to wait for.
    deps.stopSignInListener(home)
    rmSync(pendingKeyFile(home), { force: true })
    if (flags['found-key'] === 'no') {
      state = settleRefusalForLater(ctx, home, state, flags)
      flags = { ...flags, 'found-key': undefined }
    }
    saveSetupState(home, (state = withoutAnyWish(state)))
  }
  // A key kept since is newer than a recorded "Later".
  const keyChoice = keyReceived(home) ? 'ask' : modelKeyChoice(flags, state)
  // Skipping the key settles a failed sign-in at once (also before a Windows restart, when the step is not next).
  const settled = keyChoice === 'skip' ? settleSkippedSignIn(state) : state
  if (keyChoice !== (state.modelKeyChoice ?? 'ask') || settled !== state) {
    state = { ...settled, modelKeyChoice: keyChoice }
    saveSetupState(home, state)
  }
  const requestedApp = explicitApp(flags)
  // Remembered at once: this call can end long before the app step, and the next one is a plain `kovo setup --json`.
  if (requestedApp !== undefined && state.app === null)
    saveSetupState(home, (state = { ...state, namedApp: { ...requestedApp, cwd: ctx.cwd } }))
  if (flags['key-stdin']) {
    const given = await keepGivenKey(ctx, home, state, flags, deps)
    if (given.kind === 'not_kept') {
      // `kovo status --json` reports it until it is fixed; with the key step passed, what that has recorded still counts.
      if (!isPassed(state.steps.model_key)) state = recordSignInFailure(home, given.failure, ctx.now())
      return emitTypedKeyIssue(ctx, recordEmit, flags, home, state, given.outcome)
    }
  }
  if (keyReceived(home) && withReceivedKey(state) !== state) saveSetupState(home, (state = withReceivedKey(state)))
  flags = { ...flags, 'skip-model-key': keyChoice === 'skip' }
  const chosen = await chooseLinuxRuntime(ctx, flags, deps, home, state)
  state = chosen.state
  // Read at each answer: what the sandbox says can make the note untrue.
  let { note } = chosen
  let emit = (...answer) => withNote(withNote(recordEmit, left), note)(...answer)
  if (keyPrompt.kind === 'save_and_stop') {
    // The person at the keyboard is done once Kovo has the key: what still runs is the agent's to watch.
    const report = emit
    emit = (status, message, data = {}, ...rest) =>
      data.next?.kind === 'running' && keyReceived(home)
        ? emitKeySaved(report, flags, home, state, data)
        : report(status, message, data, ...rest)
  }
  /** What a lab boot this call finished says about the lab's data and learned about its build hosts, for the final message. */
  let learned = ''
  /** What the check of a scan worker has to say although setup is ready. */
  let workerWarnings = []
  /** The next answer that is printed carries `warnings`, of the lab, booted or restored, or of a key. */
  const tellLabWarnings = warnings => {
    if (warnings.length === 0) return
    addNews(say => (status, message, data = {}, fixes = [], more = []) => say(status, message, data, fixes, [...warnings, ...more]))
  }
  /**
   * How the labs of other apps are, asked when that answer is printed: until then a lab can have started. Each look of a command that waits
   * adds it, and one answer says it once.
   */
  const tellOtherLabs = () =>
    addNews(say => async (status, message, data = {}, fixes = [], more = []) => {
      const others = await labsNowWarnings(local, lookOf(local, home, deps), home, { skip: [setupLabs(local, home).app] })
      return say(status, message, data, fixes, [...others, ...more])
    }, 'other labs')
  if ((flags['restart-now'] || flags['restart-later']) && !state.restartPending) {
    throw new CliError('Kovo is not waiting for a Windows restart.', { exitCode: 8 })
  }
  /** How long the background jobs of the step worked: one can be from before this call. @type {number | null} */
  let jobsMs = null
  const onJobEnded = tookMs => {
    jobsMs = (jobsMs ?? 0) + tookMs
    lines.jobTook(jobsMs)
  }
  const local = {
    ...ctx, env: { ...ctx.env, KOVO_HOME: home }, onJobRestarted: text => say(text), onNote: text => say(text), onJobEnded,
    force: flags.force === true,
  }
  /** Tell the user at once, and again in this call's final message. */
  const say = text => {
    ctx.err(`[kovo] ${text}`)
    emit = withNote(emit, text)
  }
  /** Say `text` now and in this call's final message, when there is something to say. @param {string | null} text */
  const tell = text => {
    if (text !== null) say(text)
  }
  /** The window after a Windows restart: the user's coding agent, and not this call, explains what they have to do. */
  const inChat = () => surface === 'resume_window' && readyReader(surface, state) === 'person_with_agent'
  /** Kovo works in the background, which gives the user time for the key: the same answer asks for it. */
  const atWork = async (step, poll) => {
    if (keyReceived(home)) keyCame()
    if (inChat()) return emitRunning(emit, state, step, poll)
    const { said, asks } = await keyAhead(ctx, home, state, flags, deps, { ask: interactive ? deps.ask : null, show: () => {} })
    state = loadSetupState(home, ctx.now())
    said.forEach(say)
    // A question about a found key ends this call: its answer is printed, and has the ways to answer.
    if (asks?.kind === 'outcome' && asks.outcome.kind === 'needs_human') askMeanwhile(asks.outcome)
    return emitRunningAndKey(emit, state, step, poll, asks)
  }
  /** A start job that did not leave Kovo live. @param {import('./setup-revival.mjs').StackRevival} started */
  const notStarted = (step, started) =>
    started.kind === 'running' ? atWork(step, started.poll) : emitStart(emit, state, step, started)
  // The job that starts Docker would find this out only later.
  await refuseThroughLink(local, home)
  if (requestedApp !== undefined && (state.app !== null || state.hadAddress)) {
    const change = await changeApp(local, home, state, requestedApp, flags, deps)
    if (change.kind === 'needs_human') {
      // Not what the next plain call should try again. Read again: a clone can take long, as the menu of the app step.
      const { namedApp: refused, ...unnamed } = loadSetupState(home, ctx.now())
      if (refused !== undefined) saveSetupState(home, (state = unnamed))
      const still = `${change.reason} Nothing was changed.`
      return emit('needs_human', still, { ...dataOf(state), candidates: change.candidates }, change.fixes)
    }
    if (change.kind === 'changed') {
      state = change.state
      say(change.note)
      addNews(say => withCrlfWarning(say, ctx, change.app.path, change.crlfScripts))
      tell(await deps.appDriveNote(local, change.app.path))
    }
  }
  const runtime = deps.runtime(ctx, interactive)
  if (state.restartPending && state.restart?.bootId === (await deps.bootId(ctx))) {
    state = { ...state, restart: withChat(ctx, surface, state.restart) }
    saveSetupState(home, state)
    return handleRestart(ctx, flags, deps, runtime, state, home, interactive, show, emit, keyPrompt)
  }
  if (state.restartPending && state.restart?.choice === 'pending') {
    state = { ...state, restart: { ...state.restart, choice: 'later' } }
    saveSetupState(home, state)
  }
  goesOnAfterUser(ctx, home, state)
  state = chatIsBack(home, surface, state)
  await settleJobs(local, home, state, deps)
  dropShownFailures(home, state, ctx.now())
  // A revival that runs a step's job shows that step, like the step machine below does.
  const announce = step => show(step, true)
  // The window shows a failed lab boot but leaves it for the agent, which must read it before another boot starts.
  const reader = !agentDriven(state) ? 'person' : surface === 'resume_window' ? 'window' : 'agent'
  /** The start that follows the sandbox by itself: a call that reads the end of the sandbox job waits for it as for one of its own. */
  let onStart = onRunning(reader)
  /** A call with a code says at once what became of it, and waits for no job. */
  const isAtOnce = lines.broughtCode && reader === 'agent'
  /** Until when this call waits for a job of its own. */
  const jobDeadline = () => (isAtOnce ? ctx.now() : deadline)
  /**
   * Install the sandbox: a background job on Windows (UAC dialog, WSL install) and Linux (VM download and first boot), so
   * no call blocks for minutes.
   */
  const installSandbox = async () => {
    announce('runtime')
    const job = await installOrPoll()
    if (job.kind === 'finished' && job.result.kind === 'ready') {
      over('runtime')
      if (!isAtOnce) onStart = 'wait'
    }
    return job
  }
  const installOrPoll = async () => {
    if (ctx.platform === 'win32' || ctx.platform === 'linux') {
      const job = await installRuntimeJob(local, home, deps, jobDeadline(), reader)
      // "So Kovo uses Docker instead" is wrong when that cannot work; the refusal has the KVM reason too.
      if (job.kind === 'finished' && 'because' in job.result && job.result.because === 'no_systemd') note = null
      return job
    }
    const result = await runtime.install()
    if (result.kind === 'ready') local.stackRuntime = result
    return { kind: 'finished', result }
  }
  await deps.allowWslUp(local)
  // Also when the engine answers and nothing starts it: inside WSL its keeper can be gone.
  if (isPassed(state.steps.runtime)) tell(await deps.wslNews(local))
  let recovered = false
  /** A start that found no sandbox, once per call: what setup does about it. Any other end of a start passes through. */
  const recover = async started => {
    if (started.kind !== 'issue' || recovered) return started
    const { kind } = started.result
    // `blocked` is about Kovo's own Docker, which a user whose own Docker is only stopped does not need.
    if (kind !== 'missing' && (kind !== 'blocked' || (await reusedDockerDown(local, home)) === null)) return started
    recovered = true
    return recoverSandbox(local, home, state, deps, installSandbox, say)
  }
  // An earlier call left the sandbox's programs being installed again: Kovo starts after that.
  if (isPassed(state.steps.runtime) && stepJobStatus(home, state, 'runtime', ctx.now())?.kind === 'running') {
    const job = await installSandbox()
    if (job.kind === 'running') return atWork('runtime', job.poll)
    if (job.result.kind !== 'ready') return emitRuntimeIssue(emit, state, 'runtime', job.result)
    if (job.result.restarted) say(ENGINE_RESTARTED)
  }
  const engineOf = () => deps.labEngine(local, home)
  /**
   * Once Docker runs: nothing but the user starts a lab without a start record from here on.
   * @returns the answer that ends this call when that is not certain, else null
   */
  const holdLabs = async () => {
    const { said, failed: open } = await holdOldLabs(local, engineOf, home)
    tellLabNews(local, said)
    // The proof is from before that.
    if (said.length > 0) live = { ...live, lab: 'unproven' }
    if (open.length === 0) return null
    const next = { kind: 'run', step: 'start', command: STEP_COMMAND_RESUME }
    return emit('error', open.join(' '), stoppedData(state, next), [remediation('Try again', STEP_COMMAND_RESUME)])
  }
  /** A lab step that is still to come asks about the folder of its lab itself. */
  const offWarnings = () => {
    const repo = folderOfApp(state)
    return labsOffWarnings(local, engineOf, home, [repo], isPassed(state.steps.lab_boot) ? null : repo)
  }
  let live = await recover(await reviveStack(local, home, state, deps, jobDeadline(), announce, reader, tell))
  if (live.kind === 'installing') return atWork('runtime', live.poll)
  if (live.kind === 'reopened') state = live.state
  // With the sandbox back, or its steps open again, this goes on like any other call.
  if (live.kind === 'reopened' || live.kind === 'repaired')
    live = await reviveStack(local, home, state, deps, jobDeadline(), announce, reader, tell)
  if (live.kind !== 'live') return notStarted('start', live)
  if (isPassed(state.steps.start)) over('start')
  // Before anything looks at a lab: one that stands still answers nobody.
  if (isPassed(state.steps.start)) (await endStandstill(local, engineOf, home)).forEach(say)
  const notHeld = isPassed(state.steps.start) ? await holdLabs() : null
  if (notHeld !== null) return notHeld
  if (live.lab === 'unproven' && isPassed(state.steps.start)) {
    const limits = await limitsBeforeLab(local, home, deps, state, { deadline, reader, say })
    if (limits.kind === 'running') return atWork('runtime', limits.poll)
    if (limits.kind === 'issue') return emitRuntimeIssue(emit, state, 'runtime', limits.result)
    if (limits.kind === 'restarted') live = await reviveStack(local, home, state, deps, jobDeadline(), announce, reader, tell)
    if (live.kind !== 'live') return notStarted('start', live)
  }
  if (isPassed(state.steps.start)) {
    state = await stopLeftLabs(local, home, state, deps, say)
    const settled = await settleBefore(local, engineOf, home, labRecorded(state))
    settled.said.forEach(say)
    // The proof is from before that.
    if (settled.stopped.length > 0) live = { ...live, lab: 'unproven' }
  }
  let areOthersBack = false
  /** The labs of other apps, once the one of this app has its memory: also those of a command that was cut off. */
  const bringOthersBack = async () => {
    const app = folderOfApp(state)
    await settleOtherLabs(local, home, deps, app)
    await startStoppedLabs(local, home, deps, app, 'untried')
    tellOtherLabs()
    areOthersBack = true
  }
  const rechecked = await recheckModel(ctx, home, state, flags, deps)
  state = rechecked.state
  const keyNotKnown = rechecked.warnings.length > 0
  /**
   * A lab that Kovo does not start by itself, and the user does not want back now: setup goes on without it.
   * @type {import('./setup-revival.mjs').StoppedLab | null}
   */
  let rests = null
  const mayStart = async stopped => {
    if (!interactive || keyPrompt.kind !== 'none' || rests !== null) return false
    const answer = await askToStartLab(deps, home, stopped)
    if (answer.kind === 'yes' && answer.sameApp !== null) local.sameApp = answer.sameApp
    return answer.kind === 'yes'
  }
  /** The person said no: this call does not ask again. */
  let bootsLater = false
  /** Setup does not boot a lab whose files changed by itself: the person at the terminal says whether they are finished. */
  const mayBoot = async ({ changed }) => {
    if (!interactive || keyPrompt.kind !== 'none' || bootsLater) return false
    const question = `The lab files are written, and the lab has not started with them yet (${changed.join(', ')}). Start the lab now?`
    bootsLater = (await confirm(deps.ask, question, 'yes')) !== 'yes'
    return !bootsLater
  }
  /** What the person said yes to, as `kovo lab boot` in a terminal does it: this call waits for its end. */
  const bootForPerson = async repo => {
    await deps.askLabVendors(repo, args => ctx.runner('git', args, {}))
    announce('lab_boot')
    const poll = await labJobEnd(local, home, setupLabBoot(home, state, repo, yesFor(local, home, repo)), deps)
    // That wait is not what the rest of this call may take.
    deadline = ctx.now() + JOB_WAIT_MS
    return poll
  }
  const outcomeOf = (repo, result, poll) =>
    labOutcome(result, { ...labData(result), source: bootSource(home, repo, ctx.now(), poll) }, ctx)
  const bringLabBack = async () => {
    const back = await reviveLab(local, home, state, deps, deadline, announce, reader)
    if (back.kind === 'ask' && (await mayBoot(back))) {
      const repo = labRecorded(state)
      const poll = await bootForPerson(repo)
      recordLabBoot(home, outcomeOf(repo, labJobResult(poll), poll), ctx.now)
      state = loadSetupState(home, ctx.now())
      return labRevival(poll)
    }
    if (back.kind !== 'stopped') return back
    if (await mayStart(back)) return reviveLab(local, home, state, deps, deadline, announce, reader)
    rests = back
    return { kind: 'live', warnings: [] }
  }
  const lab = live.lab === 'proven' ? { kind: 'live', warnings: takeRestoreWarnings(home, state, ctx.now()) } : await bringLabBack()
  if (isPassed(state.steps.start)) {
    await bringOthersBack()
    tellLabWarnings(await offWarnings())
  }
  if (lab.kind !== 'live') return emitLabRevival(emit, state, lab, labReturn(ctx, home, state, ctx.now()))
  if (isPassed(state.steps.lab_boot)) over('lab_boot')
  tellLabWarnings(lab.warnings)
  const running = rests === null ? labRecorded(state) : null
  if (running !== null) tellLabWarnings(await forgottenUsersNow(ctx, home, running, deps.labRpc(local, home, deps)))
  const call = {
    get deadline() {
      return deadline
    },
    reader,
    say,
    // The same recovery as after a computer restart: one background job for Kovo, which goes on with the lab.
    bringBack: async () => {
      const started = await reviveStack(local, home, state, deps, jobDeadline(), announce, reader, tell)
      if (started.kind !== 'live') return { kind: 'kovo_down', started }
      over('start')
      const back = await bringLabBack()
      if (back.kind === 'live') over('lab_boot')
      return back.kind === 'live' ? back : { kind: 'lab_down', lab: back }
    },
  }
  /** @param {string} command the call that takes the key up @param {boolean} inChat */
  const takeKey = async (command, inChat) => {
    const taken = await modelKeyStep(ctx, home, state, flags, deps, {
      ...{ sink: 'save', command, inChat, ask: interactive ? deps.ask : null, say },
      show: source => show('model_key', true, source),
    })
    if (!('outcome' in taken)) throw new CliError('The key step ended without an outcome.')
    emit = withNote(emit, taken.note)
    return taken.outcome
  }
  /** Save a key after its step has passed. @returns the answer that ends this call, or null once the key is saved */
  const redoKey = async () => {
    const kept = pendingKeyRecord(home)
    // The key can come in a later call. Setup can have noted that very region, and the dashboard has moved the model since.
    const wish = flags['model-region'] === undefined ? null : askedPlace(flags, state)
    if (wish !== null) saveSetupState(home, (state = { ...state, modelProvider: wish }))
    const outcome = await takeKey(FINISH_MODEL_KEY, false)
    // A redo only records success: the skipped record keeps later steps valid until the key is saved.
    if (outcome.kind !== 'done' && keyPrompt.kind !== 'none') return emitTypedKeyIssue(ctx, emit, flags, home, state, outcome)
    if (outcome.kind !== 'done') {
      const status = outcome.kind === 'needs_human' ? 'needs_human' : 'error'
      return emit(status, outcome.reason, keyRedoData(state, outcome), outcome.fixes ?? outcome.remediation)
    }
    state = advance(home, 'model_key', outcome, ctx.now())
    over('model_key')
    dropPendingKey(home, kept)
    return null
  }
  const hasNewKey = rechecked.opensKeyStep || keyReceived(home)
  if (isPassed(state.steps.model_key) && (hasNewKey || (await wantsOtherKey(ctx, home, state, flags, deps, keyNotKnown)))) {
    const stopped = await redoKey()
    if (stopped !== null) return stopped
  } else {
    // The user gave the key that counts, so the no was not about that one.
    if (flags['found-key'] === 'no' && isPassed(state.steps.model_key)) forgetKeyRefusal(home)
    // Setup goes on with the key it has saved: this yes takes back a no to that one. With an open step it still has to know whose key was
    // refused, until there is another.
    if (flags['found-key'] === 'yes' && state.steps.model_key.status === 'done' && state.declinedKeyPlace !== undefined)
      saveSetupState(home, (state = { ...state, declinedKeyPlace: undefined }))
    if (state.modelProvider !== undefined) {
      const settled = await settleRegionWish(ctx, home, state, deps)
      if (settled.state !== state) saveSetupState(home, (state = settled.state))
      tellLabWarnings(settled.warnings)
    }
  }
  // With an agent driving, `--key-prompt` runs in the user's own terminal only to take the key.
  if (keyPrompt.kind === 'save_and_stop' && state.steps.model_key.status === 'done')
    return emitKeySaved(emit, flags, home, state, dataOf(state))
  if (isPassed(state.steps.model_key)) {
    const keys = await keyStanding(ctx, localConnection(ctx, home), state, deps, keyNotKnown)
    tellLabWarnings([...lostKeyWarnings(keys), ...rechecked.warnings])
  }

  // Setup was already finished: this call only revived it (engine, server, lab).
  const revivedOnly = nextStep(state) === null
  for (let step = nextStep(state); step !== null; step = nextStep(state)) {
    // Read once: a key that comes while this step runs is newer than the one it saves.
    const kept = step === 'model_key' ? pendingKeyRecord(home) : null
    const skipKey = flags['skip-model-key'] && kept === null
    const answered =
      // It shows itself once it knows where the key comes from.
      step === 'model_key' ||
      (step === 'app' && (state.app !== null || state.namedApp !== undefined))
    show(step, !answered)
    const stepStarted = ctx.now()
    jobsMs = null
    const callMs = () => Math.max(0, Math.floor(ctx.now() - stepStarted))
    let outcome
    switch (step) {
      case 'preflight': {
        const checked = await deps.preflight(ctx, home)
        const { facts, checks, warnings } = checked
        if (checked.kind === 'ready') tell(proxyNote(checked))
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
        await forgetGoneDocker(local, home)
        const job = await installSandbox()
        if (job.kind === 'running') return atWork(step, job.poll)
        outcome = runtimeOutcome(job.result)
        if (outcome.kind === 'done' && typeof outcome.details.notice === 'string') ctx.err(`[kovo] ${outcome.details.notice}`)
        if (outcome.kind === 'done') tell(await deps.wslNews(local))
        if (outcome.kind === 'restart_required') {
          const { bootId } = job.result
          state = {
            ...applyOutcome(state, step, outcome, ctx.now(), jobsMs ?? callMs()),
            restart: withChat(ctx, surface, { ...state.restart, bootId, choice: 'pending' }),
          }
          saveSetupState(home, state)
          appendSetupLog(home, `step=runtime outcome=restart_required ms=${callMs()}`)
          return handleRestart(ctx, flags, deps, runtime, state, home, interactive, show, emit, keyPrompt)
        }
        break
      }
      case 'start': {
        // Starting Kovo can take minutes: it runs in a background job and this call reports progress.
        const started = await recover(await bringStackUp(local, home, state, deps, jobDeadline(), announce, onStart, tell))
        if (started.kind === 'installing') return atWork('runtime', started.poll)
        if (started.kind === 'reopened') state = started.state
        // Nothing to record for this step: the loop goes on with the first open one.
        if (started.kind === 'reopened' || started.kind === 'repaired') continue
        if (started.kind !== 'live') return notStarted(step, started)
        const open = await holdLabs()
        if (open !== null) return open
        tellLabWarnings(await offWarnings())
        outcome = completed({ url: localConnection(local, home).origin })
        break
      }
      case 'model_key': {
        outcome = skipKey
          ? ((await keptKeyOutcome(ctx, home, state, deps, say)) ??
            { kind: 'skipped', reason: `Skipped. Add ${aKey(wantedPlace(state))} later in the dashboard.` })
          : await takeKey(STEP_COMMAND_RESUME, inChat())
        break
      }
      case 'app': {
        const result = state.app
          ? { kind: 'selected', app: state.app, crlfScripts: [] }
          : await pickNamedApp(local, state, flags, deps, interactive)
        if (result.kind === 'selected')
          addNews(say => withCrlfWarning(say, ctx, result.app.path, result.crlfScripts))
        // Once: a later call finds the app chosen.
        if (state.app === null && result.kind === 'selected') {
          tell(await deps.appDriveNote(local, result.app.path))
          // Read again: a menu can wait long, and `kovo lab boot` in another terminal notes its boot meanwhile.
          saveSetupState(home, (state = withOtherApp(loadSetupState(home, ctx.now()), result.app, ctx.now())))
        }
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
        const repo = state.app.path
        const left = await dropReadyOfDownLab(local, home, state, repo, deps, deadline)
        let task = await setupLabTask(local, home, state, repo, deps, left)
        if (task.kind === 'stopped' && (await mayStart(task))) task = await setupLabTask(local, home, state, repo, deps, left)
        const isJob = task.kind === 'lab_boot' || task.kind === 'lab_restore'
        const saidYes = task.kind === 'ask' && (await mayBoot(task))
        const poll = saidYes ? await bootForPerson(repo) : isJob ? await pollLabTask(local, home, task, deps, jobDeadline(), reader) : null
        if (poll?.kind === 'crashed') task = (await labHeld(local, home, repo, deps)) ?? task
        if (task.kind === 'stopped') {
          outcome = labStopped(local, task)
          break
        }
        if (poll === null && task.kind === 'ask') {
          const fixes = [remediation('Boot the lab once its files are written', LAB_BOOT)]
          outcome = { kind: 'pending', status: 'ok', reason: task.reason, fixes }
          break
        }
        if (task.kind === 'error') {
          // Setup again, not `kovo lab boot`: that would run the seeds again on the data of the kept lab.
          const fixes = [remediation('Try again once Docker answers', STEP_COMMAND_RESUME)]
          state = advance(home, step, { ...failed(task.reason, fixes), command: STEP_COMMAND_RESUME }, ctx.now(), callMs())
          return emit('error', task.reason, dataOf(state), fixes)
        }
        if (poll.kind === 'running') return emitRunning(emit, state, step, poll)
        const result = labJobResult(poll)
        outcome = outcomeOf(repo, result, poll)
        // Setup restores it again; a boot would run the seeds on its data. Only without its lab file there is nothing to restore from.
        if (task.kind === 'lab_restore' && outcome.kind === 'failed')
          outcome = { ...outcome, remediation: restoreFixes(result), command: restoreCommand(result) }
        if (task.kind === 'lab_restore' && outcome.kind === 'needs_human') {
          const picked = 'Run the command of the option the user picks (data.vendorQuestions), then run setup again'
          outcome = { ...outcome, fixes: [remediation(picked, STEP_COMMAND_RESUME)] }
        }
        if (result.kind === 'ready') {
          learned = databaseNote(result.database) + buildHostsNote(result.buildHosts)
          tellLabWarnings(labWarnings(result))
          const older = task.kind === 'lab_boot' ? olderFiles(local, home, repo) : null
          const again = `\`${namedLabBoot(local, repo, labFileOf(home, repo))}\` starts it with the changes.`
          if (older !== null) tellLabWarnings([{ code: 'lab_runs_older_files', message: `${older} ${again}` }])
        }
        break
      }
      case 'ready': {
        const worker = await scanWorkerOutcome(local, home, deps, null, call)
        if (isRecovering(worker)) return emitRecovering(emit, state, worker, labReturn(ctx, home, state, ctx.now()))
        if (worker.kind !== 'done') {
          outcome = worker
          break
        }
        workerWarnings = worker.warnings
        show(step, true)
        if (worker.warnings.length === 0) await deps.removeOlderImages(local, home)
        // Setup ends in the chat: no browser opens and no sign-in link is spent (`kovo login` mints one on request).
        // Setup is finished: the logon task that resumes it after a restart has done its job.
        if (ctx.platform === 'win32') await deps.unregisterResumeTask(ctx)
        outcome = completed({ dashboardUrl: localConnection(ctx, home).origin })
        break
      }
      default:
        throw new CliError('Unexpected setup step.')
    }

    // Another terminal brought a key while this step looked for one: the step takes it now.
    if (step === 'model_key' && outcome.kind !== 'done' && kept === null && keyReceived(home)) continue
    state = advance(home, step, outcome, ctx.now(), jobsMs ?? callMs())
    appendSetupLog(home, `step=${step} outcome=${outcome.kind} ms=${callMs()}`)
    // The last step stays open until this call answers: the lab may still have to come back.
    if ((outcome.kind === 'done' && step !== 'ready') || outcome.kind === 'skipped') over(step)
    if (outcome.kind === 'skipped') continue
    if (outcome.kind === 'done') {
      if (step === 'model_key') dropPendingKey(home, kept)
      if (step === 'model_key' && keyPrompt.kind === 'save_and_stop') return emitKeySaved(emit, flags, home, state, dataOf(state))
      continue
    }
    if (step === 'model_key' && keyPrompt.kind !== 'none') return emitTypedKeyIssue(ctx, emit, flags, home, state, outcome)
    return emitStopped(emit, dataOf(state), step, outcome)
  }
  // The steps this call ran (e.g. `start` after an engine switch) may have left a booted lab down: never report ready
  // before the lab answers again.
  if (!revivedOnly) {
    const after = await bringLabBack()
    if (after.kind !== 'live') return emitLabRevival(emit, state, after, labReturn(ctx, home, state, ctx.now()))
    over('lab_boot')
    tellLabWarnings(after.warnings)
    // This call started Kovo, and only now it is known which app is setup's.
    if (!areOthersBack) await bringOthersBack()
  }
  if (revivedOnly) {
    // The engine may have changed since setup finished: a scan worker must still start.
    const proven = live.lab === 'proven' ? deps.liveProof.server(home) : null
    const worker = await scanWorkerOutcome(local, home, deps, proven, call)
    if (isRecovering(worker)) return emitRecovering(emit, state, worker, labReturn(ctx, home, state, ctx.now()))
    // A revive that ends ready records a fresh `ready`: the window a failed revive left open closes on that signal.
    const outcome = worker.kind === 'done' ? completed(state.steps.ready.details) : worker
    state = advance(home, 'ready', outcome, ctx.now())
    if (worker.kind !== 'done') return emitStopped(emit, dataOf(state), 'ready', worker)
    workerWarnings = worker.warnings
    // An unchanged server has nothing older behind it that an earlier call did not see.
    if (proven === null && worker.warnings.length === 0) await deps.removeOlderImages(local, home)
  }
  // A key that came while this call was past the key step: no later call might save it.
  if (keyReceived(home)) {
    const stopped = await redoKey()
    if (stopped !== null) return stopped
  }
  if (rests !== null) {
    const { message, next, live: stopped, fixes } = labStoppedAnswer(local, rests)
    return emit('needs_human', message, { ...stoppedData(state, next), live: stopped }, [...fixes, ...skippedFixes(state)], workerWarnings)
  }
  // Only the dashboard origin: a `delivered` flag an older setup recorded no longer means anything.
  const { dashboardUrl } = state.steps.ready.details
  const readyFor = readyReader(surface, state)
  const report = readyReport(ctx, { dashboardUrl }, readyFor)
  // A person whose agent drives setup gets the question about committing `.kovo/` from it, in the chat.
  const appRepo = state.app?.path ?? null
  const commit = readyFor === 'person_with_agent' ? '' : commitOfferText(ctx, home, await labCommitOffer(ctx, home, appRepo))
  // From the record: the lab can be from an earlier call, or from `kovo lab boot`.
  const booted = state.steps.lab_boot
  const notCovered = booted.status === 'done' ? notCoveredNote(/** @type {any} */ (booted.details).vendors) : ''
  return emit('ok', `${report.message}${notCovered}${learned}${commit}`, { ...dataOf(state), ...report.data }, [
    ...report.fixes,
    ...skippedFixes(state),
  ], workerWarnings)
}

/** The check of a scan worker waits: the engine starts again, or Kovo or its lab did not come back after that. */
const isRecovering = worker => ['running', 'kovo_down', 'lab_down'].includes(worker.kind)

/**
 * @param {Extract<Awaited<ReturnType<typeof scanWorkerOutcome>>, { kind: 'running' | 'kovo_down' | 'lab_down' }>} worker
 * @param {import('./setup-state.mjs').LabReturn} way
 */
function emitRecovering(emit, state, worker, way) {
  switch (worker.kind) {
    case 'running':
      return emitRunning(emit, state, 'runtime', worker.poll)
    case 'kovo_down':
      return emitStart(emit, state, 'start', worker.started)
    case 'lab_down':
      return emitLabRevival(emit, state, worker.lab, way)
    default:
      throw new CliError('Unexpected scan worker recovery.')
  }
}

/**
 * This call did nothing: the app is in a folder Kovo cannot test from here.
 * @param {import('./setup-state.mjs').SetupState} state @param {import('./folder-place.mjs').FolderRefusal} refusal
 */
function emitRefusedApp(emit, state, { reason, hint }) {
  const next = { kind: 'needs_human', step: 'app', reason, action: hint, command: STEP_COMMANDS.app }
  return emit('needs_human', `${reason} ${hint}`, stoppedData(state, next), [
    remediation('Or test another app: name it with --app-folder or --app-github', null),
  ])
}

/**
 * A step that did not finish: its reason and what to do next. `ready` fails only when this computer cannot scan.
 * @param {ReturnType<typeof statusData>} data
 */
function emitStopped(emit, data, step, outcome) {
  const status =
    outcome.kind === 'needs_human'
      ? 'needs_human'
      : outcome.kind === 'pending'
        ? outcome.status
        : step === 'lab_boot'
          ? 'lab_boot_failed'
          : step === 'runtime' || step === 'preflight' || step === 'ready'
            ? 'env_missing'
            : 'error'
  return emit(
    status,
    outcome.reason,
    { ...data, ...outcome.data },
    outcome.fixes ?? outcome.remediation ?? [remediation(outcome.action)],
  )
}

/**
 * What helps after a restore of a kept lab failed: another one. A boot is only the last way out, except when the lab file is
 * gone: every restore fails then, and the boot says which file to write.
 */
const restoreFixes = result => {
  const boot = goneLabFileBoot(result)
  if (boot !== null)
    return [
      remediation(`${LAB_FILE_GONE} Else run this: Kovo says which file to write`, boot),
      remediation('Once the lab file is back, run setup again', STEP_COMMAND_RESUME),
    ]
  return [
    ...kovoFixes(result),
    remediation('Try again: setup restores the lab it kept, with its data', STEP_COMMAND_RESUME),
    remediation('If that never works, boot the lab anew: this runs its seeds again on the kept data', LAB_BOOT),
  ]
}

/** The one command to run next after a failed restore: the one that {@link restoreFixes} names for it. */
const restoreCommand = result => goneLabFileBoot(result) ?? STEP_COMMAND_RESUME

/**
 * A lab revival that did not end live. @param {Exclude<import('./setup-revival.mjs').LabRevival, { kind: 'live' }>} lab
 * @param {import('./setup-state.mjs').LabReturn} way
 */
function emitLabRevival(emit, state, lab, way) {
  if (lab.kind === 'running') return emitRunning(emit, state, 'lab_boot', lab.poll)
  const command = way === 'restore' && lab.kind === 'failed' && lab.result.kind !== 'cancelled' ? restoreCommand(lab.result) : LAB_BOOT
  const stopped = stoppedData(state, { kind: 'run', step: 'lab_boot', command })
  if (lab.kind === 'ask') {
    return emit('ok', lab.reason, stopped, [
      remediation('Boot the lab once its files are written', LAB_BOOT),
    ])
  }
  if (lab.kind === 'error') {
    const next = { kind: 'run', step: 'lab_boot', command: STEP_COMMAND_RESUME }
    return emit('error', lab.reason, stoppedData(state, next), [remediation('Try again once Docker answers', STEP_COMMAND_RESUME)])
  }
  if (lab.kind !== 'failed') throw new CliError('Unexpected lab revival result.')
  if (lab.result.kind === 'cancelled')
    return emit('ok', lab.result.reason, { ...stopped, ...labData(lab.result) }, labBootFixes(lab.result))
  const data = { ...stopped, ...labData(lab.result), restored: false }
  if (lab.result.kind === 'lab_file_missing') {
    const gone = `The lab stopped, and its lab file ${lab.result.path} is gone. Write it again.`
    return emit('lab_file_needed', gone, data, labBootFixes(lab.result))
  }
  const hint = lab.result.kind === 'failed' ? lab.result.hint : 'reason' in lab.result ? lab.result.reason : ''
  return emit('lab_boot_failed', `The lab stopped (for example after a restart) and Kovo could not restore it. ${hint}`, data,
    way === 'restore' ? restoreFixes(lab.result) : [...kovoFixes(lab.result), remediation('Boot the lab again', LAB_BOOT)])
}

/** A start job that did not leave Kovo live. @param {import('./setup-revival.mjs').StackRevival} started */
function emitStart(emit, state, step, started) {
  switch (started.kind) {
    case 'running':
      return emitRunning(emit, state, step, started.poll)
    case 'issue':
      return emitRuntimeIssue(emit, state, step, started.result)
    case 'error': {
      const reason = redactText(started.reason, { max: Number.POSITIVE_INFINITY })
      // `status`: the start asks the user something first.
      const { status = 'error' } = started
      return emit(status, reason, stoppedData(state, { kind: 'run', step, command: STEP_COMMANDS[step] }), [
        ...started.fixes,
        ...(started.fixes.some(({ command }) => command === STEP_COMMAND_RESUME)
          ? []
          : [remediation(status === 'error' ? 'Retry starting Kovo' : 'Then go on with setup', STEP_COMMAND_RESUME)]),
      ])
    }
    default:
      throw new CliError('Unexpected start result.')
  }
}
