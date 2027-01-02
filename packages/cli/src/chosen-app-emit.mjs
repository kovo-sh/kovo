// @ts-check
// What `kovo setup` and `kovo status` print about the chosen app works from the folder the caller is in. A `kovo lab …` or
// `kovo persona …` command acts on the lab of the current folder first, so in the folder of another app it needs to name this one.
import { chosenLabRepo, labScopedEmit } from './lab-repo.mjs'
import { resolveProject } from './project-resolve.mjs'
import { FIRST_SCAN } from './setup-ready.mjs'
import { labProjectId, loadSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {(status: string, message: string, data?: any, fixes?: any[], warnings?: any[]) => any} Emit
 * @typedef {{ cwd: string, platform: NodeJS.Platform, now: () => number }} AppCtx
 */

/**
 * The first scan starts with the test accounts of the chosen app, also when the current folder holds the lab of another one.
 * @param {Emit} emit @param {AppCtx} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @returns {Promise<Emit>}
 */
async function firstScanEmit(emit, ctx, home, state) {
  const projectId = state.app === null ? null : labProjectId(state, state.app.path)
  if (projectId === null) return emit
  const here = await resolveProject(ctx, home)
  if (here.kind !== 'none' && here.projectId === projectId) return emit
  const named = kovoCommand(['persona', 'list', '--project', projectId, '--json'], ctx)
  const later = ` The current folder belongs to another app: run the later commands in ${state.app.path}.`
  return (status, message, data, fixes = [], warnings) =>
    emit(
      status,
      `${message.replaceAll(`\`${FIRST_SCAN}\``, () => `\`${named}\``)}${later}`,
      data,
      fixes.map(fix => (fix.command === FIRST_SCAN ? { ...fix, command: named } : fix)),
      warnings,
    )
}

/**
 * Wrap the emit of `kovo setup` and `kovo status`: commands about the chosen app name it when the current folder is another
 * app's, and its lab file when that is not the usual one.
 * @param {Emit} emit @param {AppCtx} ctx @param {{ gitTopLevel: (ctx: { cwd: string }) => Promise<string | null> }} deps
 * @param {string} home @returns {Emit}
 */
export function chosenAppEmit(emit, ctx, deps, home) {
  return async (status, message, data = {}, fixes = [], warnings = []) => {
    let say = emit
    if (fixes.some(fix => fix.command === FIRST_SCAN)) say = await firstScanEmit(say, ctx, home, loadSetupState(home, ctx.now()))
    if (JSON.stringify([message, data, fixes, warnings]).includes('kovo lab ')) {
      const lab = await chosenLabRepo(ctx, home, deps, loadSetupState(home, ctx.now()))
      if (lab !== null && (lab.otherHere || lab.labFile !== null)) say = labScopedEmit(say, lab)
    }
    return say(status, message, data, fixes, warnings)
  }
}
