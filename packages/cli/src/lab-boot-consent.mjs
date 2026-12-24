// Whether `kovo setup` may boot the app's lab on its own. Setup boots a lab file it finds finished (a teammate's
// committed lab, the lab that ran before `kovo lab down`). A file in `.kovo/` that changed since setup last had a reason
// to trust it is somebody's work in progress: only an explicit `kovo lab boot` says it is ready.
import { existsSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { LAB_COMPOSE_FILE } from './lab-boot.mjs'

/**
 * @typedef {{ kind: 'boot' } | { kind: 'ask', reason: string }} LabBootConsent `ask`: setup reports `reason` and waits
 *   for `kovo lab boot`
 */

/** Kovo itself writes this one. */
const KOVO_WRITTEN = '.gitignore'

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
 * No lab file yet is `boot`: the boot itself reports that it is missing.
 * @param {import('./setup-state.mjs').SetupState} state @param {string} repo @returns {LabBootConsent}
 */
export function labBootConsent(state, repo) {
  if (!existsSync(join(repo, LAB_COMPOSE_FILE))) return { kind: 'boot' }
  const dir = join(repo, '.kovo')
  const since = Date.parse(trustedSince(state))
  // Subfolders hold what Kovo writes (`runs/`, `emulate/`).
  const changed = readdirSync(dir, { withFileTypes: true })
    .filter(entry => entry.isFile() && entry.name !== KOVO_WRITTEN && statSync(join(dir, entry.name)).mtimeMs > since)
    .map(entry => `.kovo/${entry.name}`)
    .sort()
  if (changed.length === 0) return { kind: 'boot' }
  return {
    kind: 'ask',
    reason: `Setup did not boot the lab on its own, because its files changed since setup started or last booted it (${changed.join(', ')}). ` +
      'Finish writing them, then boot the lab.',
  }
}
