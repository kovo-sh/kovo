// The repo a lab-scoped command (`kovo lab boot|down`) acts on, and the remediation that keeps acting on it.
import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { userShellQuote } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * Where the repo came from: `flag` = `--repo`; `cwd` = the current folder (it has `.kovo/lab.json`, git or not) or the
 * git repo holding it (it has a `.kovo/` lab, or setup chose no local app); `setup_app` = the app `kovo setup`
 * selected. `platform` shapes the quoting of `--repo` in remediation commands for the user's shell (PowerShell on
 * Windows).
 * @typedef {{ kind: 'flag' | 'cwd' | 'setup_app', repo: string, selectedRepo: string | null, platform: string }} LabRepo
 */

/**
 * One rule for every lab-scoped command: explicit `--repo` wins; else the current folder when it has
 * `.kovo/lab.json` (a plain folder without git too); else the cwd's git repo when it has a `.kovo/` lab; else the
 * setup-selected app; else the cwd's git repo (a first boot before setup picked an app).
 * @param {{ cwd: string, platform: string }} ctx @param {{ repo?: string }} flags
 * @param {{ gitTopLevel: (ctx: { cwd: string }) => Promise<string | null> }} deps
 * @param {{ app: import('./setup-state.mjs').SetupApp | null }} state
 * @returns {Promise<LabRepo | null>} null when neither the current folder nor setup names a local app
 */
export async function findLabRepo(ctx, flags, deps, state) {
  const selected = state.app && state.app.kind !== 'url' ? state.app.path : null
  const selectedRepo = selected === null ? null : resolve(ctx.cwd, selected)
  const { platform } = ctx
  if (flags.repo !== undefined) return { kind: 'flag', repo: resolve(ctx.cwd, flags.repo), selectedRepo, platform }
  const cwd = resolve(ctx.cwd)
  if (existsSync(join(cwd, '.kovo', 'lab.json'))) return { kind: 'cwd', repo: cwd, selectedRepo, platform }
  const top = await deps.gitTopLevel(ctx)
  const cwdRepo = top === null ? null : resolve(ctx.cwd, top)
  if (cwdRepo !== null && existsSync(join(cwdRepo, '.kovo')))
    return { kind: 'cwd', repo: cwdRepo, selectedRepo, platform }
  if (selectedRepo !== null) return { kind: 'setup_app', repo: selectedRepo, selectedRepo, platform }
  if (cwdRepo !== null) return { kind: 'cwd', repo: cwdRepo, selectedRepo, platform }
  return null
}

/** {@link findLabRepo} for a command that needs a repo. @type {(...args: Parameters<typeof findLabRepo>) => Promise<LabRepo>} */
export async function resolveLabRepo(...args) {
  const lab = await findLabRepo(...args)
  if (lab === null) throw new CliError('Choose a local app with kovo setup or pass --repo.', { exitCode: 8 })
  return lab
}

/** The envelope's account of which repo the call used. @param {LabRepo} lab */
function labRepoData(lab) {
  return { labRepo: { source: lab.kind, path: lab.repo } }
}

const LAB_COMMAND = /^kovo lab (boot|down|logs|mail|vendor)(?=\s|$)/

/**
 * The same `kovo lab …` command with `--repo` when the call resolved to a repo other than the setup-selected one, so
 * running it acts on the same lab. Other commands (and ones already naming `--repo`) pass through unchanged.
 * @template {string | null | undefined} C @param {LabRepo} lab @param {C} command @returns {C | string}
 */
export function labCommand(lab, command) {
  if (lab.repo === lab.selectedRepo || typeof command !== 'string' || /\s--repo(\s|=)/.test(command)) return command
  const head = LAB_COMMAND.exec(command)
  return head ? `${head[0]} --repo ${userShellQuote(lab, lab.repo, '--repo')}${command.slice(head[0].length)}` : command
}

/** A `kovo lab …` command quoted in prose (`` `kovo lab boot --json` ``). */
const QUOTED_LAB_COMMAND = /`(kovo lab (?:boot|down|logs|mail|vendor)(?:\s[^`]*)?)`/g

/**
 * Prose with every quoted `kovo lab …` command run through `labCommand`, so "retry `kovo lab boot …`" names the same
 * `--repo` as the remediation commands beside it. @param {LabRepo} lab @param {string} text
 */
function scopeLabText(lab, text) {
  return text.replace(QUOTED_LAB_COMMAND, (_quoted, command) => `\`${labCommand(lab, command)}\``)
}

/**
 * Remediation for a lab-scoped call: every `kovo lab …` command keeps `--repo` (see `labCommand`), in its prose too.
 * @template {{ text: string, command?: string | null }} F @param {LabRepo} lab @param {F[]} fixes @returns {F[]}
 */
function scopeLabFixes(lab, fixes) {
  return fixes.map(fix => {
    const command = labCommand(lab, fix.command)
    const text = scopeLabText(lab, fix.text)
    return command === fix.command && text === fix.text ? fix : { ...fix, text, command }
  })
}

/**
 * Wrap an onboarding `emit` so every envelope reports the lab repo, names the lab folder in its message, and keeps
 * `--repo` in its lab commands (remediation and prose alike).
 * @param {(status: string, message: string, data?: object, fixes?: any[]) => number} emit @param {LabRepo} lab
 */
export function labScopedEmit(emit, lab) {
  return (status, message, data = {}, fixes = []) =>
    emit(
      status,
      `${scopeLabText(lab, message)} Lab folder: ${lab.repo}.`,
      { ...data, ...labRepoData(lab) },
      scopeLabFixes(lab, fixes),
    )
}
