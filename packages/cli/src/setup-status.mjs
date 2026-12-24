// `kovo status`: setup progress, a running setup or job, and whether a finished setup is still live.
import { withInstallBehind } from './install-behind.mjs'
import { recheckModelCredit, withCreditWarning } from './model-credit.mjs'
import { resolveHome } from './rpc.mjs'
import { isPassed, loadSetupState, statusData } from './setup-state.mjs'
import { activeSetupRun } from './setup-lock.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { restartStatusWithSignIn } from './signin-failure.mjs'
import { restartChoices, waitingRestartSignIn } from './setup-windows.mjs'
import { localConnection, remediation, skippedFixes, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { JOB_WAIT_MS, labRecorded, probeLab, setupRunStatus, stepJobStatus } from './setup-jobs.mjs'
import { serverStatus } from './server-pin.mjs'
import { setupDeps } from './setup-deps.mjs'

const STATUS = 'kovo status --json'

/** True when setup booted a lab that no longer answers from Kovo's network, or that Kovo has no record of. */
async function labIsDown(ctx, home, state, deps) {
  return (await probeLab(ctx, home, state.app.path, deps, ctx.now() + JOB_WAIT_MS)).kind !== 'live'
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
