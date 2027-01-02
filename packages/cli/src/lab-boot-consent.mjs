// Whether `kovo setup` may boot the app's lab on its own. Setup boots a lab file it finds finished (a teammate's
// committed lab, the lab that ran before `kovo lab down`). A file in `.kovo/` that changed since setup last had a reason
// to trust it is somebody's work in progress: only an explicit `kovo lab boot` says it is ready.
import { existsSync, readdirSync, statSync } from 'node:fs'
import { join, posix, resolve } from 'node:path'
import { LAB_COMPOSE_FILE } from './lab-boot.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { advance, loadSetupState, nextStep, saveSetupState } from './setup-state.mjs'

/**
 * @typedef {{ kind: 'boot' } | { kind: 'ask', reason: string, changed: string[] }} LabBootConsent `ask`: setup reports `reason`
 *   and waits for `kovo lab boot`, or asks the person at the terminal; `changed`: the files, in the app folder
 */

/**
 * Kovo itself writes these: the `.gitignore` that keeps the secrets out of git, and the secrets file the lab boot fills
 * (sign-in clients, Supabase keys) before it can fail. `lab.json` is not one of them, because the user and the agent edit
 * it too: Kovo's own writes there keep the time of their last edit (`lab-repo-config.mjs` `writeLabManifest`).
 */
const KOVO_WRITTEN = new Set(['.gitignore', posix.basename(LAB_ENV_FILE)])

/**
 * When the lab files setup may boot were last known good: the lab's last successful boot, else the clone setup made
 * itself (its files are as new as the clone), else the start of setup.
 * @param {import('./setup-state.mjs').SetupState} state @returns {string}
 */
function trustedSince(state) {
  const { lab_boot: boot, app } = state.steps
  if (boot.status === 'done') return boot.at
  return state.app?.kind === 'github' && app.status === 'done' ? app.at : state.startedAt
}

/**
 * No lab file yet, or no `.kovo/` folder (the named lab file is outside it), is `boot`: the boot itself reports what is wrong.
 * @param {import('./setup-state.mjs').SetupState} state @param {string} repo
 * @param {string} [composeFile] the lab file that setup would boot @returns {LabBootConsent}
 */
export function labBootConsent(state, repo, composeFile = LAB_COMPOSE_FILE) {
  const dir = join(repo, '.kovo')
  if (!existsSync(resolve(repo, composeFile)) || !statSync(dir, { throwIfNoEntry: false })?.isDirectory()) return { kind: 'boot' }
  const since = Date.parse(trustedSince(state))
  // Subfolders hold what Kovo writes (`runs/`, `emulate/`).
  const changed = readdirSync(dir, { withFileTypes: true })
    .filter(entry => entry.isFile() && !KOVO_WRITTEN.has(entry.name) && statSync(join(dir, entry.name)).mtimeMs > since)
    .map(entry => `.kovo/${entry.name}`)
    .sort()
  if (changed.length === 0) return { kind: 'boot' }
  return {
    kind: 'ask',
    changed,
    reason: `Setup did not boot the lab on its own, because its files changed since setup started or last booted it (${changed.join(', ')}). ` +
      'Finish writing them, then boot the lab.',
  }
}

/**
 * Record a finished `kovo lab boot` of setup's own repo. While setup waits on the lab boot step, any outcome settles
 * it. Once the step is done, only a successful boot updates it: it is the lab's new last successful boot, so files the
 * user explicitly booted are trusted for setup's later re-boots; a failed re-boot leaves the earlier success standing.
 * @param {string} home @param {import('./setup-state.mjs').StepOutcome} outcome @param {() => number} now
 * @param {number | null} [tookMs] how long the boot took; null: not known
 */
export function recordLabBoot(home, outcome, now, tookMs = null) {
  const state = loadSetupState(home, now())
  const reboot = outcome.kind === 'done' && state.steps.lab_boot.status === 'done'
  if (nextStep(state) === 'lab_boot' || reboot) advance(home, 'lab_boot', outcome, now(), tookMs)
}

/**
 * Record a finished `kovo lab boot` of an app setup has not chosen: when setup is told to test that app, the files the user
 * booted are trusted.
 * @param {string} home @param {string} repo @param {import('./setup-state.mjs').StepOutcome} outcome @param {() => number} now
 */
export function recordOtherLabBoot(home, repo, outcome, now) {
  const state = loadSetupState(home, now())
  if (outcome.kind !== 'done' || (state.app === null && !state.hadAddress)) return
  saveSetupState(home, { ...state, labBoots: { ...state.labBoots, [repo]: new Date(now()).toISOString() } })
}
