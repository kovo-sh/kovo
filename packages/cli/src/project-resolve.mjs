// The Kovo project a command without `--project` acts on: the lab booted for the current folder, else the app
// `kovo setup` chose, by the same repo rule as `kovo lab boot`.
import { dirname, resolve } from 'node:path'
import { knownFolder } from './app-folder.mjs'
import { gitTopLevel } from './app-pick.mjs'
import { labProjectName } from './lab-engine.mjs'
import { readLabRecord } from './lab-record.mjs'
import { findLabRepo } from './lab-repo.mjs'
import { labProjectId, loadSetupState } from './setup-state.mjs'

/**
 * @typedef {{ repo: string, name: string }} ProjectLab `name`: the lab's compose project
 * @typedef {{ kind: 'lab', projectId: string, lab: ProjectLab } | { kind: 'running_url', projectId: string }
 *   | { kind: 'none' }} ResolvedProject
 */

/** The lab booted from exactly this folder, by the path Kovo knows it by. @param {string} home @param {string} path */
function labAt(home, path) {
  const repo = knownFolder(home, [], path)
  const name = labProjectName(repo)
  const record = readLabRecord(home, name)
  return record === null ? null : { record, lab: { repo, name } }
}

/** The lab booted from the nearest folder at or above `cwd`. @param {string} home @param {string} cwd */
function nearestLab(home, cwd) {
  for (let dir = resolve(cwd); ; dir = dirname(dir)) {
    const found = labAt(home, dir)
    if (found !== null) return found
    if (dirname(dir) === dir) return null
  }
}

/**
 * The lab record `kovo lab boot` wrote for the repo containing `cwd`, or null.
 * @param {string} home @param {string} cwd @returns {import('./lab-boot.mjs').LabRecord | null}
 */
export function labForCwd(home, cwd) {
  return nearestLab(home, cwd)?.record ?? null
}

/**
 * @param {{ cwd: string, platform: string, now: () => number }} ctx @param {string} home
 * @returns {Promise<ResolvedProject>}
 */
export async function resolveProject(ctx, home) {
  const near = nearestLab(home, ctx.cwd)
  if (near !== null) return { kind: 'lab', projectId: near.record.projectId, lab: near.lab }
  const state = loadSetupState(home, ctx.now())
  if (state.app?.kind === 'url') {
    // A running app has no lab: setup's lab step recorded the project it registered instead.
    const rec = state.steps.lab_boot
    const projectId = rec.status === 'done' ? rec.details.projectId : undefined
    return typeof projectId === 'string' ? { kind: 'running_url', projectId } : { kind: 'none' }
  }
  const found = await findLabRepo(ctx, home, {}, { gitTopLevel }, state)
  if (found === null) return { kind: 'none' }
  const projectId = labAt(home, found.repo)?.record.projectId ?? labProjectId(state, found.repo)
  return projectId === null
    ? { kind: 'none' }
    : { kind: 'lab', projectId, lab: { repo: found.repo, name: labProjectName(found.repo) } }
}
