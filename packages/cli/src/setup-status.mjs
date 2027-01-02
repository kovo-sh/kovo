// `kovo status`: setup progress, a running setup or job, and whether a finished setup is still live and can still scan. It only looks:
// what is off stays off, and what is missing stays missing (`onlyLooking`).
import { agentExitCode } from './agent-envelope.mjs'
import { chosenAppEmit } from './chosen-app-emit.mjs'
import { withGuide } from './guide.mjs'
import { withInstallBehind } from './install-behind.mjs'
import { elsewhereWarnings } from './kovo-elsewhere.mjs'
import { recheckModelCredit, withCreditWarning } from './model-credit.mjs'
import { resolveHome } from './rpc.mjs'
import { connect } from './runs.mjs'
import { keptData, withKeptData } from './kept-data.mjs'
import { WAIT_UNTIL_OVER } from './agent-wait.mjs'
import { keyLine } from './key-line.mjs'
import { keyPlace, keyReceived, keyTurn, modelKeyState, withReceivedKey } from './model-key-state.mjs'
import { keyName } from './model-providers.mjs'
import { isPassed, loadSetupState, statusData } from './setup-state.mjs'
import { activeSetupRun } from './setup-lock.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { watchSetup } from './setup-watch.mjs'
import { labRecorded } from './setup-revival.mjs'
import { restartStatusWithSignIn } from './signin-failure.mjs'
import { RESTART_QUESTION, restartChoices, waitingSignInAhead } from './setup-windows.mjs'
import { scanBlock, scansAtWork, shownScans } from './scan-overview.mjs'
import { screenOf } from './terminal-progress.mjs'
import {
  AFTER_SIGN_IN, AFTER_TYPED_KEY, FINISH_MODEL_KEY, localConnection, PASTE_CODE, remediation, skippedFixes, STEP_COMMAND_RESUME, WAIT_FIX, waitForKey,
} from './setup-recovery.mjs'
import {
  askLeftQuestion, JOB_WAIT_MS, LAB_BOOT, LAB_STARTED, labHeld, labLiveness, labReturn, markFailureShown, setupLabWay,
  stepJobStatus, unreadRestoreWarnings, withLastStart, workNow,
} from './setup-jobs.mjs'
import { labsDueWarnings } from './nested-labs.mjs'
import { labsNowWarnings, lookOf } from './lab-now.mjs'
import { olderFiles } from './lab-standing.mjs'
import { labsStandingStill } from './lab-standstill.mjs'
import { labsOffWarnings, stopsToAsk } from './lab-without-record.mjs'
import { serverStatus, unfinishedUpdate } from './server-pin.mjs'
import { unfinishedStart, versionBefore } from './stack-back.mjs'
import { setupDeps } from './setup-deps.mjs'
import { onlyLooking, whyNotStarted } from './stack-engine.mjs'
import { KEY_LOST, keyStanding, lostKeyWarnings, openKeyState } from './setup-kept-key.mjs'
import { capital } from './util.mjs'
import { offSinceDown } from './runtime/index.mjs'
import { offText } from './sandbox-stop.mjs'
import { appRepo } from './setup-job-poll.mjs'
import { nameEnd } from './told.mjs'
import { labStoppedAnswer, labUnknownAnswer } from './setup-lab-stopped.mjs'
import { uncheckedWarning } from './scan-worker.mjs'
import { adminTurn, bootIdNow, restartTurn, vendorKeyTurns } from './user-steps.mjs'

const KEPT_LAB = 'Kovo kept the lab of this app with its data. Run setup to go on with it; it is not booted again.'

/** @param {object} overrides setup port overrides for hermetic tests */
export const cmdSetupStatus = (ctx, flags, overrides = {}) =>
  onboardingCommand(ctx, flags, 'status', async emit => {
    if (!flags.watch) return answerStatus(ctx, flags, overrides, emit)
    ctx.out(await watchSetup(ctx, resolveHome(ctx, flags.dir), flags, overrides))
    return agentExitCode('status', 'ok')
  })

/**
 * What the user has done since the open step of setup asked for it, which setup has not seen yet; empty: nothing.
 * @param {import('./setup-state.mjs').SetupState} state @param {string | null} bootId
 */
function stepsOver(ctx, home, state, bootId) {
  const isNext = !isPassed(state.steps.lab_boot) && isPassed(state.steps.app)
  const keys = isNext ? vendorKeyTurns(home).filter(({ repo }) => repo === appRepo(state)).map(({ turn }) => turn) : []
  const over = [restartTurn(state, bootId), adminTurn(ctx, state), ...keys].flatMap(turn => (turn?.kind === 'over' ? [turn] : []))
  return keys.some(({ kind }) => kind === 'waiting') ? [] : over
}

/**
 * While Kovo waits for the code of a sign-in, every answer of `kovo status`, and of a `kovo wait` that ends with one, has its link: a
 * new session of the agent has no other place to find it. The fix with the code leads where nothing but the user is waited for, because
 * an agent that reads it there ends its turn. A call that only asks for the key again brings nothing new.
 * @param {Function} emit @param {string} home
 */
const withCodeLink = (emit, ctx, home) => (status, message, data = {}, fixes = [], ...rest) => {
  const signIn = waitingSignInAhead(ctx, home, loadSetupState(home, ctx.now()))
  if (signIn.kind === 'none' || signIn.way !== 'code') return emit(status, message, data, fixes, ...rest)
  const text = message.includes(signIn.url) ? message : `${message} ${signIn.reason}`
  const others = fixes.filter(fix => fix !== PASTE_CODE)
  const first = ['failed', 'run'].includes(data.next?.kind) && data.next.step !== 'model_key' ? 1 : 0
  return emit(status, text, { ...data, signInUrl: signIn.url }, others.toSpliced(first, 0, PASTE_CODE), ...rest)
}

/**
 * What `kovo status` says, given to `plainEmit`: `kovo wait` ends with the same answer.
 * @param {object} overrides setup port overrides for hermetic tests @param {Function} plainEmit
 */
export async function answerStatus(caller, flags, overrides, plainEmit) {
  const ctx = onlyLooking(caller)
  const deps = { ...setupDeps, ...overrides }
  const home = resolveHome(ctx, flags.dir)
  const elsewhere = activeSetupRun(home) ? [] : await elsewhereWarnings(ctx, home)
  const answer = withCodeLink(plainEmit, ctx, home)
  const plain = (status, message, data = {}, fixes = [], warnings = []) =>
    answer(status, message, data, fixes, [...warnings, ...elsewhere])
  const said = withKeptData(plain, await keptData(ctx))
  const emit = withCreditWarning(chosenAppEmit(withInstallBehind(withGuide(said), ctx), ctx, deps, home), home, () => ctx.now())
  const run = activeSetupRun(home)
  // A finished background sign-in that failed is reported (and recorded) at once; no listener is started.
  const onDisk = loadSetupState(home, ctx.now())
  const loaded = run ? onDisk : (await recheckModelCredit(ctx, home, onDisk, deps)).state
  const recorded = (run ? null : deps.recordListenerFailure(home, ctx.now())) ?? loaded
  // A key that came since (a setup that was running could not record it): the sign-in is not offered again.
  const received = keyReceived(home)
  // The browser sign-in has saved it already, and the next setup takes that up.
  const saved = !isPassed(recorded.steps.model_key) && modelKeyState(ctx, home).kind === 'saved'
  const { state, bootUnread } = withLastStart(home, received || saved ? withReceivedKey(recorded) : recorded)
  // The pinned server image and the running one the last start verified (`kovo doctor` re-reads it live).
  const lab = labReturn(ctx, home, state, ctx.now())
  const known = statusData(state, lab)
  // The command that started the boot reads its end: it says where the lab is, and what to know of it.
  const next = bootUnread && known.next.kind === 'run' ? { ...known.next, command: LAB_BOOT } : known.next
  const data = { ...known, next, server: serverStatus(ctx, home) }
  const work = workNow(home, state, run, { platform: ctx.platform, now: ctx.now() })
  const signIn = waitingSignInAhead(ctx, home, state)
  const signInData = signIn.kind === 'none' ? {} : { signInUrl: signIn.url }
  const awaitsCode = signIn.kind === 'waiting' && signIn.way === 'code'
  const engineOf = () => deps.labEngine(ctx, home)
  const look = lookOf(ctx, home, deps)
  /** Kovo works, with what there is to say of it. */
  const emitWorking = async (/** @type {string} */ progress, /** @type {Record<string, any>} */ about) => {
    const said = signIn.kind === 'none' ? progress : `${progress} ${signIn.reason}`
    const all = { ...data, ...about, ...signInData }
    // Of the lab of this app the answer itself speaks.
    const isStarting = run !== null || ['runtime', 'start'].includes(about.next.step)
    const waiting = await labsNowWarnings(ctx, look, home, { skip: [], own: appRepo(state), isStarting })
    if (awaitsCode) {
      // As in the answer of setup: the user answers in the chat, so the agent has nothing to wait for.
      const { reason, action } = signIn
      const command = isPassed(state.steps.model_key) ? FINISH_MODEL_KEY : STEP_COMMAND_RESUME
      const answer = { ...all, next: { kind: 'needs_human', step: 'model_key', reason, action, command } }
      return emit('ok', said.replace(` ${WAIT_UNTIL_OVER}`, ''), answer, [PASTE_CODE], waiting)
    }
    return emit('ok', flags.json && !said.includes(WAIT_UNTIL_OVER) ? `${said} ${WAIT_UNTIL_OVER}` : said, all, [WAIT_FIX], waiting)
  }
  if (run && work?.kind === 'running') {
    // Records of the parked steps describe the previous run, not this one.
    const steps = data.steps.map(rec =>
      isPassed(rec)
        ? rec
        : { step: rec.step, status: rec.step === work.data.next.step ? 'running' : 'pending' },
    )
    return emitWorking(work.message, { steps, ...work.data })
  }
  // A job the last `kovo setup --json` call left running (the Windows sandbox job waits on the UAC dialog), also one
  // that restores Kovo or the lab after every step has passed.
  if (work?.kind === 'running') return emitWorking(work.message, work.data)
  const came = stepsOver(ctx, home, state, await bootIdNow(ctx, deps, state))
  if (came.length > 0 && data.next.kind !== 'complete') {
    for (const { end } of came) nameEnd(ctx, home, end)
    const next = { kind: 'run', step: data.next.step, command: data.next.command }
    const message = `${came.map(({ said }) => said).join(' ')} Go on with setup.`
    return emit('ok', message, { ...data, complete: false, next }, [remediation('Continue setup', next.command)])
  }
  if (!state.restartPending) await askLeftQuestion(ctx, home, state, deps)
  const health = isPassed(state.steps.start) && !state.restartPending ? await deps.checkHealth(ctx, localConnection(ctx, home)) : null
  /** What there is to say of setup's lab when Kovo does not start it by itself. */
  let rests = null
  /** The question that setup would ask now: one about the folder of the lab. That the user stopped the lab is none. */
  const isAsked = () => rests?.next.kind === 'needs_human' && rests.live.kind !== 'lab_stopped'
  const restsSay = () => (rests === null ? [] : [{ code: rests.live.kind, message: rests.message }])
  const restsBy = found => {
    if (found.kind === 'stopped') rests = labStoppedAnswer(ctx, found)
    if (found.kind === 'error') rests = labUnknownAnswer(found.reason)
  }
  /** Setup's lab, when Docker is off although something answers as the server. @param {unknown} error */
  const notAsked = error => ({ kind: /** @type {const} */ ('error'), reason: `${whyNotStarted(error)}.`, fixes: [] })
  // Without the server the answer is about Kovo.
  if (health?.ok && data.next.step === 'lab_boot' && appRepo(state) !== null)
    restsBy(await setupLabWay(ctx, home, state, appRepo(state), deps).catch(notAsked))
  if (work !== null && rests === null) {
    markFailureShown(ctx, home, state, work.step, { kind: 'crash' })
    // Nothing runs any more (e.g. after a restart): polling status would wait forever, so send the agent to setup.
    const next = { kind: 'run', step: work.step, command: STEP_COMMAND_RESUME }
    return emit('ok', work.message, { ...data, complete: false, job: work.job, next }, [
      remediation('Continue setup', STEP_COMMAND_RESUME),
    ])
  }
  /** Labs that the next `kovo setup` stops, labs that stay off, and what a finished restore of the lab has to tell, which that setup still tells. */
  let labSays = []
  /**
   * What the server says of the keys it uses. One that waits to be saved takes their place.
   * @type {import('./setup-kept-key.mjs').KeyStanding}
   */
  let keys = { kind: 'fine' }
  const unfinished = health?.ok ? unfinishedUpdate(ctx, home, STEP_COMMAND_RESUME) : null
  const updateFixes = unfinished === null ? [] : [remediation('Finish the update of Kovo', STEP_COMMAND_RESUME)]
  if (health !== null) {
    // What is down now may be down because the job that was restoring it crashed: then say so.
    const downBecause = (step, message, /** @type {string | null} */ update = null) => {
      const restore = stepJobStatus(home, state, step, ctx.now())
      if (restore?.kind !== 'crashed') return { message, job: {} }
      markFailureShown(ctx, home, state, step, { kind: 'crash' })
      // The update names the command already.
      return { message: update === null ? restore.message : `${update} ${restore.reason}`, job: { job: restore.job } }
    }
    if (health.ok) {
      if (!received) keys = await keyStanding(ctx, localConnection(ctx, home), state, deps)
      const due = await labsDueWarnings(ctx, engineOf, home, labRecorded(state))
      labSays = [
        ...(unfinished === null ? [] : [{ code: 'update_unfinished', message: unfinished }]),
        ...due.map(({ code, message }) => ({ code, message })),
        ...(await labsNowWarnings(ctx, look, home, { skip: due.map(({ repo }) => repo), own: appRepo(state) })),
        ...(await labsStandingStill(ctx, engineOf, home))
          .map(({ what, next }) => ({ code: 'lab_stands_still', message: `${capital(what)}. ${next}` })),
        ...(await labsOffWarnings(ctx, engineOf, home, [appRepo(state)], rests === null ? null : appRepo(state))),
        ...lostKeyWarnings(keys),
      ]
    }
    const live = health.ok ? await labLiveness(ctx, home, state, deps, ctx.now() + JOB_WAIT_MS).catch(notAsked) : null
    if (live !== null) restsBy(live)
    const booted = labRecorded(state)
    if (live?.kind === 'live' && booted !== null && stopsToAsk(ctx, home, booted))
      restsBy((await labHeld(ctx, home, booted, deps).catch(notAsked)) ?? live)
    if (live !== null && !['live', 'stopped', 'error'].includes(live.kind)) {
      const command = STEP_COMMAND_RESUME
      const [down, message] = live.kind === 'part_off'
        ? [{ kind: 'lab_part_off', off: live.off }, `The lab app runs, but a part of its lab that Kovo runs is off: ${live.off.join(', ')} ` +
          '(for example after a restart). A scan would test a broken app. Run setup to start it; the app keeps running.']
        : [{ kind: 'lab_down' }, 'The lab app is not running (for example after a restart). Run setup to restore it.']
      const why = downBecause('lab_boot', message)
      return emit(
        'ok',
        why.message,
        { ...data, ...why.job, complete: false, live: down, next: { kind: 'run', step: 'lab_boot', command } },
        [remediation('Restore the lab and continue setup', command)],
        labSays,
      )
    }
    if (!health.ok) {
      const command = STEP_COMMAND_RESUME
      const vm = await deps.vmState(ctx, home)
      const off = await offSinceDown(ctx, home)
      const stopped = vm === null || vm === 'running' ? '' : ` The Kovo VM is ${vm}; setup starts it.`
      const where = vm === 'absent' ? ' The Kovo VM is no longer there; setup installs it again.' : stopped
      const update = off ? null : (await unfinishedStart(ctx, home, command)) ?? unfinishedUpdate(ctx, home, command)
      // Not a crash that a stopped machine could have caused either: the user stopped Kovo.
      const why = off
        ? { message: `${offText(ctx)} That is no fault: run setup to start it again.`, job: {} }
        : downBecause('start', update ?? 'Kovo is not running (for example after a restart). Run setup to start it again.', update)
      return emit(
        'ok',
        `${why.message}${off ? '' : where}`,
        {
          ...data,
          ...why.job,
          complete: false,
          live: vm === null ? { kind: 'down' } : { kind: 'down', vm },
          next: { kind: 'run', step: 'start', command },
        },
        [remediation('Start Kovo again and continue setup', command), ...(off ? [] : versionBefore(home)?.fixes ?? [])],
      )
    }
    labSays = [...labSays, ...(unreadRestoreWarnings(home, state) ?? [])]
  }
  if (data.complete && received) {
    const next = { kind: 'run', step: 'model_key', command: STEP_COMMAND_RESUME }
    return emit('ok', 'Run setup to save the new key.', { ...data, complete: false, next }, [
      remediation(`Save the new ${keyName(keyPlace(home, state))}`, STEP_COMMAND_RESUME),
    ])
  }
  if (data.complete && unfinished !== null && rests === null) {
    const next = { kind: 'run', step: 'start', command: STEP_COMMAND_RESUME }
    const says = labSays.filter(({ code }) => code !== 'update_unfinished')
    return emit('ok', unfinished, { ...data, complete: false, next }, updateFixes, says)
  }
  // Setup asks for it before any step that is still open, and before it checks a scan worker.
  if (keys.kind === 'open' && !isAsked()) {
    const next = { kind: 'run', step: 'model_key', command: STEP_COMMAND_RESUME }
    const text = `Setup is not complete. ${keys.said} Run setup: it asks for a new ${keyName(keyPlace(home, state))}.`
    const answer = { ...data, complete: false, next, modelKey: openKeyState(ctx, home) }
    const says = labSays.filter(({ code }) => code !== KEY_LOST)
    return emit('ok', text, answer, [...keys.fixes, ...updateFixes], [...says, ...restsSay()])
  }
  // Setup's last check, as setup remembers it: only setup starts a scan worker.
  const worker = data.complete ? await deps.scanWorkerRemembered(ctx, home).catch(error => whyNotStarted(error) && null) : null
  if (data.complete && worker === null && !isAsked()) {
    const next = { kind: 'run', step: 'ready', command: STEP_COMMAND_RESUME }
    return emit(
      'ok',
      'Setup is not complete: Kovo has not seen a scan worker start since its Docker engine or its server last changed. Run ' +
        'setup to check it.',
      { ...data, complete: false, next },
      [remediation('Check that scans can run', STEP_COMMAND_RESUME)],
      [...labSays, ...restsSay()],
    )
  }
  const workerSays = worker?.kind === 'unchecked' ? [uncheckedWarning(worker.reason)] : []
  if (rests !== null && !state.restartPending) {
    const { message, next, live, fixes } = rests
    const answer = { ...data, complete: false, live, next }
    return emit(isAsked() ? 'needs_human' : 'ok', message, answer, [...fixes, ...updateFixes, ...skippedFixes(state)], [...labSays, ...workerSays])
  }
  const older = bootUnread ? olderFiles(ctx, home, appRepo(state)) : null
  const started = [...(bootUnread ? [LAB_STARTED] : []), ...(older === null ? [] : [older])].map(text => `${text} `).join('')
  const message = data.complete
    ? 'Kovo setup is complete.'
    : `${started}${
      data.next.reason ?? (data.next.step === 'lab_boot' && lab === 'restore' ? KEPT_LAB : `Next setup step: ${data.next.step}.`)}`
  if (state.restartPending) {
    // A sign-in front-loaded before the restart that failed leads, with its fixes before the restart choices.
    const restart = restartStatusWithSignIn(state, RESTART_QUESTION, restartChoices)
    if (signIn.kind === 'none') return emit('ok', restart.message, data, restart.fixes)
    return emit('ok', `${signIn.reason} ${restart.message}`, { ...data, ...signInData }, restart.fixes)
  }
  if (data.next.kind === 'needs_human' && data.next.step === 'model_key' && keyTurn(ctx, home, false).kind === 'waiting') {
    if (awaitsCode)
      return emit('ok', message, { ...data, ...signInData }, [PASTE_CODE, ...skippedFixes(state)], [...labSays, ...workerSays])
    const wait = waitForKey(data.next.command, keyLine(home)?.kind === 'given' ? AFTER_TYPED_KEY : AFTER_SIGN_IN)
    return emit('ok', message, { ...data, next: { ...data.next, command: wait.command } }, [wait], [...labSays, ...workerSays])
  }
  const fixes = data.complete
      ? skippedFixes(state)
      : data.next.kind === 'failed'
        ? data.next.remediation
        : [remediation('Continue setup', data.next.command), ...skippedFixes(state)]
  if (data.next.kind === 'failed') markFailureShown(ctx, home, state, data.next.step, { kind: 'failure', reason: data.next.reason })
  // Setup is over: what goes on now is a scan, if anything.
  const scans = data.complete && health?.ok ? await scansAtWork(ctx, connect(ctx, flags), home) : []
  if (scans.length > 0 && !flags.json) ctx.out(`${scanBlock(home, scans, screenOf(process.stdout, ctx)).join('\n')}\n`)
  const shown = flags.json ? shownScans(home, scans) : {}
  return emit('ok', message, { ...data, ...shown }, fixes, [...labSays, ...workerSays])
}
