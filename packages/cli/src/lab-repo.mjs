// The repo a lab-scoped command (`kovo lab boot|down`) acts on, and the remediation that keeps acting on it.
import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { appFolders, knownFolder, namedFolder } from './app-folder.mjs'
import { labFileOf, unusualLabFile } from './lab-state.mjs'
import { userShellQuote } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * Where the repo came from: `flag` = `--repo`; `cwd` = the current folder (it has `.kovo/lab.json`, git or not) or the
 * git repo holding it (it has a `.kovo/` lab, or setup chose no local app); `setup_app` = the app `kovo setup`
 * selected. `platform` shapes the quoting of `--repo` in remediation commands for the user's shell (PowerShell on
 * Windows). `otherHere`: the same command without `--repo`, run in the current folder, acts on another repo. `labFile`: the lab file
 * that `kovo lab boot` has to name for this lab, null for the usual one.
 * @typedef {{ kind: 'flag' | 'cwd' | 'setup_app', repo: string, selectedRepo: string | null, platform: string,
 *   otherHere: boolean, labFile: string | null }} LabRepo
 */

/**
 * One rule for every lab-scoped command: explicit `--repo` wins; else the current folder when it has
 * `.kovo/lab.json` (a plain folder without git too); else the cwd's git repo when it has a `.kovo/` lab; else the
 * setup-selected app; else the cwd's git repo (a first boot before setup picked an app).
 * The repo is the path Kovo knows the folder by (`knownFolder`).
 * @param {{ cwd: string, platform: string }} ctx @param {string} home @param {{ repo?: string }} flags
 * @param {{ gitTopLevel: (ctx: { cwd: string }) => Promise<string | null> }} deps
 * @param {import('./setup-state.mjs').SetupState} state
 * @returns {Promise<LabRepo | null>} null when neither the current folder nor setup names a local app
 */
export async function findLabRepo(ctx, home, flags, deps, state) {
  const known = path => knownFolder(home, appFolders(state), resolve(ctx.cwd, path))
  const selected = state.app && state.app.kind !== 'url' ? state.app.path : null
  const selectedRepo = selected === null ? null : resolve(ctx.cwd, selected)
  const { platform } = ctx
  if (flags.repo !== undefined) {
    const repo = namedFolder(home, appFolders(state), resolve(ctx.cwd, flags.repo))
    const here = await findLabRepo(ctx, home, {}, deps, state)
    return { kind: 'flag', repo, selectedRepo, platform, otherHere: here?.repo !== repo, labFile: labFileToName(home, repo) }
  }
  /** @param {'cwd' | 'setup_app'} kind @param {string} repo @returns {LabRepo} */
  const found = (kind, repo) => ({ kind, repo, selectedRepo, platform, otherHere: false, labFile: labFileToName(home, repo) })
  const cwd = resolve(ctx.cwd)
  if (existsSync(join(cwd, '.kovo', 'lab.json'))) return found('cwd', known(cwd))
  const top = await deps.gitTopLevel(ctx)
  const cwdRepo = top === null ? null : known(top)
  if (cwdRepo !== null && existsSync(join(cwdRepo, '.kovo'))) return found('cwd', cwdRepo)
  if (selectedRepo !== null) return found('setup_app', selectedRepo)
  return cwdRepo === null ? null : found('cwd', cwdRepo)
}

/** @param {string} home @param {string} repo */
const labFileToName = (home, repo) => unusualLabFile(repo, labFileOf(home, repo))

/** {@link findLabRepo} for a command that needs a repo. @type {(...args: Parameters<typeof findLabRepo>) => Promise<LabRepo>} */
export async function resolveLabRepo(...args) {
  const lab = await findLabRepo(...args)
  if (lab === null) throw new CliError('Choose a local app with kovo setup or pass --repo.', { exitCode: 8 })
  return lab
}

/**
 * The app setup chose, as the repo of the lab commands `kovo setup` and `kovo status` print; null without a local app.
 * @param {Parameters<typeof findLabRepo>[0]} ctx @param {string} home @param {Parameters<typeof findLabRepo>[3]} deps
 * @param {Parameters<typeof findLabRepo>[4]} state @returns {Promise<LabRepo | null>}
 */
export async function chosenLabRepo(ctx, home, deps, state) {
  const here = await findLabRepo(ctx, home, {}, deps, state)
  if (here === null || here.selectedRepo === null) return null
  const repo = here.selectedRepo
  return { ...here, kind: 'setup_app', repo, otherHere: here.repo !== repo, labFile: labFileToName(home, repo) }
}

/** The envelope's account of which repo the call used. @param {LabRepo} lab */
function labRepoData(lab) {
  return { labRepo: { source: lab.kind, path: lab.repo } }
}

const LAB_COMMAND = /^kovo lab (boot|down|logs|mail|vendor|address)(?=\s|$)/

/**
 * The same `kovo lab …` command with `--repo` when the call resolved to a repo other than the setup-selected one, or when
 * the current folder has a lab of its own, so running it acts on the same lab. A boot also names the lab file when it is not the usual
 * one. Other commands (and ones already naming `--repo`, see `bootCommandFor`) pass through unchanged.
 * @template {string | null | undefined} C @param {LabRepo} lab @param {C} command @returns {C | string}
 */
export function labCommand(lab, command) {
  if (typeof command !== 'string' || /\s--repo(\s|=)/.test(command)) return command
  const head = LAB_COMMAND.exec(command)
  if (head === null) return command
  const isNamed = head[1] !== 'boot' || lab.labFile === null || /\s--compose-file(\s|=)/.test(command)
  const repo = lab.repo === lab.selectedRepo && !lab.otherHere ? '' : ` --repo ${userShellQuote(lab, lab.repo, '--repo')}`
  const labFile = isNamed ? '' : ` --compose-file ${userShellQuote(lab, lab.labFile, '--compose-file')}`
  return `${head[0]}${repo}${labFile}${command.slice(head[0].length)}`
}

/** A `kovo lab …` command quoted in prose (`` `kovo lab boot --json` ``). */
const QUOTED_LAB_COMMAND = /`(kovo lab (?:boot|down|logs|mail|vendor|address)(?:\s[^`]*)?)`/g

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
 * Envelope data with every `command` in it (the next step, the options of a vendor question) run through `labCommand`.
 * @param {LabRepo} lab @param {any} value @returns {any}
 */
function scopeLabData(lab, value) {
  if (Array.isArray(value)) return value.map(item => scopeLabData(lab, item))
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, key === 'command' ? labCommand(lab, item) : scopeLabData(lab, item)]),
  )
}

/**
 * Wrap an onboarding `emit` so every envelope reports the lab repo, names the lab folder in its message, and keeps
 * `--repo` in its lab commands (remediation, data and prose alike).
 * @param {(status: string, message: string, data?: object, fixes?: any[], warnings?: any[]) => number} emit @param {LabRepo} lab
 */
export function labScopedEmit(emit, lab) {
  return (status, message, data = {}, fixes = [], warnings = []) =>
    emit(
      status,
      `${scopeLabText(lab, message)} Lab folder: ${lab.repo}.`,
      { ...scopeLabData(lab, data), ...labRepoData(lab) },
      scopeLabFixes(lab, fixes),
      warnings.map(warning => ({ ...warning, message: scopeLabText(lab, warning.message) })),
    )
}
