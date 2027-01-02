// `kovo setup` app step: list the apps Kovo could test and resolve the one the agent or user confirmed.
// No framework guessing: a candidate is only a location (git repo, folder, GitHub URL, running URL); the agent or
// user picks it, and `resolveChoice` checks that it exists (or fetches it) before setup moves on.
import { randomUUID } from 'node:crypto'
import { createWriteStream, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, resolve } from 'node:path'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { extractTarGz } from './extract-tgz.mjs'
import { folderPlace, placeRefusal } from './folder-place.mjs'
import { isLabOrigin } from './lab-origin.mjs'
import { REPO_BYTES } from './line-endings.mjs'
import { outsideFetch } from './outside-request.mjs'
import { resolveHome } from './rpc.mjs'

/** Setup state file (owned by the `kovo setup` step machine); this module only reads `recentApps` from it. */
export const SETUP_STATE_FILE = 'setup-state.json'
/** Where GitHub URL picks are cloned: `<kovo home>/apps/<name>`. */
export const APPS_DIR = 'apps'

/**
 * @typedef {{ kind: 'repo', path: string, name: string }
 *   | { kind: 'folder', path: string, name: string }
 *   | { kind: 'url', origin: string }} AppPick
 * A resolved app: a local source tree (`repo` / `folder`, lab-capable) or a running origin (black-box, no lab).
 *
 * @typedef {{ kind: 'cwd_repo', pick: AppPick }
 *   | { kind: 'recent', pick: AppPick }
 *   | { kind: 'ask_folder' }
 *   | { kind: 'ask_github_url' }
 *   | { kind: 'ask_running_url' }} AppCandidate
 *
 * @typedef {{ kind: 'folder', path: string }
 *   | { kind: 'github', url: string }
 *   | { kind: 'running_url', url: string }
 *   | { kind: 'pick', pick: AppPick }} AppChoice
 *
 * @typedef {{ kind: 'resolved', app: AppPick }
 *   | { kind: 'invalid', reason: string, hint: string }} ResolveResult
 */

/**
 * The cwd's git work tree: the nearest directory at or above the cwd holding a `.git` entry (a directory, or the
 * file a linked worktree or submodule uses). No git binary needed, so it works on a fresh Windows install.
 * @param {{ cwd: string }} ctx
 * @returns {Promise<string | null>}
 */
export async function gitTopLevel(ctx) {
  for (let dir = resolve(ctx.cwd); ; dir = dirname(dir)) {
    if (existsSync(join(dir, '.git'))) return dir
    if (dirname(dir) === dir) return null
  }
}

/**
 * The app that the current folder stands for, for `--app-current` and for every `kovo lab` command alike: the folder itself when it has a
 * lab, which may be one folder of a big repository, else the git work tree around it.
 * @param {{ cwd: string }} ctx @param {(ctx: { cwd: string }) => Promise<string | null>} [topOf]
 * @returns {Promise<string | null>}
 */
export async function appFolderHere(ctx, topOf = gitTopLevel) {
  const cwd = resolve(ctx.cwd)
  const hasLab = ['lab.compose.yml', 'lab.json'].some(file => existsSync(join(cwd, '.kovo', file)))
  return hasLab ? cwd : topOf(ctx)
}

/**
 * Recent picks recorded in `<home>/setup-state.json` (`recentApps`), newest first. A missing file means no picks;
 * an unreadable or malformed file is an error, never silently treated as empty.
 * @param {{ env: Record<string, string | undefined>, homedir: string, cwd: string }} ctx
 * @returns {AppPick[]}
 */
export function readRecentPicks(ctx) {
  const file = join(resolveHome(ctx), SETUP_STATE_FILE)
  if (!existsSync(file)) return []
  const state = JSON.parse(readFileSync(file, 'utf8'))
  const recent = state?.recentApps
  if (recent === undefined) return []
  if (!Array.isArray(recent)) throw new Error(`${file}: recentApps must be an array.`)
  return recent.filter(isAppPick)
}

/** @param {unknown} value @returns {value is AppPick} */
function isAppPick(value) {
  if (!value || typeof value !== 'object') return false
  const v = /** @type {Record<string, unknown>} */ (value)
  switch (v.kind) {
    case 'repo':
    case 'folder':
      return typeof v.path === 'string' && isAbsolute(v.path) && typeof v.name === 'string'
    case 'url':
      return typeof v.origin === 'string'
    default:
      return false
  }
}

/** @param {AppPick} pick */
function pickKey(pick) {
  return pick.kind === 'url' ? `url:${pick.origin}` : `path:${pick.path}`
}

/**
 * App candidates in offer order: the app of the current folder, {@link appFolderHere} (unless {@link resolveChoice} would refuse it), then recent picks
 * (deduped), then the three "other" choices.
 * @param {{ env: Record<string, string | undefined>, homedir: string, cwd: string, platform: string, runner: Function }} ctx
 * @returns {Promise<AppCandidate[]>}
 */
export async function listCandidates(ctx) {
  /** @type {AppCandidate[]} */
  const out = []
  const seen = new Set()
  const here = placeRefusal(folderPlace(ctx, ctx.cwd)) === null ? await appFolderHere(ctx) : null
  if (here) {
    const kind = here === (await gitTopLevel(ctx)) ? 'repo' : 'folder'
    const pick = /** @type {AppPick} */ ({ kind, path: here, name: basename(here) })
    out.push({ kind: 'cwd_repo', pick })
    seen.add(pickKey(pick))
  }
  for (const pick of readRecentPicks(ctx)) {
    if (seen.has(pickKey(pick))) continue
    seen.add(pickKey(pick))
    out.push({ kind: 'recent', pick })
  }
  out.push({ kind: 'ask_folder' }, { kind: 'ask_github_url' }, { kind: 'ask_running_url' })
  return out
}

/**
 * Parse `https://github.com/<owner>/<repo>[.git]` into a clone URL, the default-branch source archive URL and a
 * directory name. Only github.com over https.
 * @param {string} raw
 * @returns {{ cloneUrl: string, archiveUrl: string, name: string } | null}
 */
export function parseGithubUrl(raw) {
  if (!URL.canParse(raw)) return null
  const url = new URL(raw)
  if (url.protocol !== 'https:' || url.hostname !== 'github.com' || url.username || url.password) return null
  if (url.search || url.hash) return null
  const parts = url.pathname.split('/').filter(Boolean)
  if (parts.length !== 2) return null
  const owner = parts[0]
  const repo = parts[1].endsWith('.git') ? parts[1].slice(0, -4) : parts[1]
  const safe = /^[A-Za-z0-9_][A-Za-z0-9._-]*$/
  if (!safe.test(owner) || !safe.test(repo)) return null
  return {
    cloneUrl: `https://github.com/${owner}/${repo}.git`,
    archiveUrl: `https://codeload.github.com/${owner}/${repo}/tar.gz/HEAD`,
    name: repo,
  }
}

/** @typedef {{ kind: 'fetched' } | { kind: 'failed', reason: string }} FetchSourceResult */

/**
 * Shallow-clone with git. `clone -c` also records the line-ending options in the new checkout, so later git commands
 * there keep the repository's bytes too (the user's `core.autocrlf=true` gave scripts CRLF endings).
 * @param {{ env: Record<string, string | undefined>, cwd: string, runner: Function }} ctx
 * @returns {Promise<FetchSourceResult>}
 */
async function cloneWithGit(ctx, cloneUrl, dest) {
  const res = await ctx.runner('git', ['clone', ...REPO_BYTES, '--depth', '1', '--', cloneUrl, dest], {
    cwd: ctx.cwd,
    env: { ...ctx.env, GIT_TERMINAL_PROMPT: '0' },
  })
  if (res.code === 0) return { kind: 'fetched' }
  const detail = String(res.stderr).trim().split('\n').at(-1) ?? ''
  return { kind: 'failed', reason: `git clone failed: ${detail}` }
}

/**
 * No git (a fresh Windows): download GitHub's default-branch tarball and unpack it with the OS `tar` (bsdtar ships
 * with Windows 10+ and macOS), or Kovo's built-in reader on a Linux without tar. It unpacks into a private staging dir that is renamed into place only on
 * success, so a failed download never leaves a half-written app folder.
 * @param {{ env: Record<string, string | undefined>, cwd: string, runner: Function }} ctx
 * @returns {Promise<FetchSourceResult>}
 */
async function downloadArchive(ctx, archiveUrl, dest) {
  const id = randomUUID()
  const staging = join(dirname(dest), `.${basename(dest)}.partial-${id}`)
  const archive = `${staging}.tar.gz`
  mkdirSync(staging, { recursive: true })
  try {
    const res = await outsideFetch(archiveUrl, { redirect: 'follow' })
    if (!res.ok || !res.body) return { kind: 'failed', reason: `Downloading ${archiveUrl} failed (HTTP ${res.status}).` }
    await pipeline(Readable.fromWeb(res.body), createWriteStream(archive, { mode: 0o600 }))
    const host = { env: ctx.env, exec: (cmd, args, opts) => ctx.runner(cmd, args, { ...opts, cwd: ctx.cwd }) }
    const unpacked = await extractTarGz(host, archive, staging, { stripComponents: 1 })
    if (unpacked.kind === 'failed') return { kind: 'failed', reason: `Unpacking the GitHub archive failed: ${unpacked.reason}` }
    renameSync(staging, dest)
    return { kind: 'fetched' }
  } catch (error) {
    return { kind: 'failed', reason: `Downloading ${archiveUrl} failed: ${error instanceof Error ? error.message : error}` }
  } finally {
    rmSync(archive, { force: true })
    rmSync(staging, { recursive: true, force: true })
  }
}

/** git answers `--version` when it is installed and runnable. */
async function hasGit(ctx) {
  return (await ctx.runner('git', ['--version'], { cwd: ctx.cwd })).code === 0
}

/**
 * Resolve a confirmed choice into an {@link AppPick}: verify a folder, fetch a GitHub URL into `<home>/apps/<name>`
 * (shallow git clone, or the source archive when git is missing), or accept the URL of an app that runs on this computer.
 * @param {{ env: Record<string, string | undefined>, homedir: string, cwd: string, platform: string, runner: Function }} ctx
 * @param {AppChoice} choice
 * @returns {Promise<ResolveResult>}
 */
export async function resolveChoice(ctx, choice) {
  switch (choice.kind) {
    case 'folder': {
      const refusal = placeRefusal(folderPlace(ctx, choice.path))
      if (refusal !== null) return { kind: 'invalid', reason: refusal.reason, hint: refusal.hint }
      const path = resolve(ctx.cwd, choice.path)
      if (!existsSync(path) || !statSync(path).isDirectory()) {
        return { kind: 'invalid', reason: `${path} is not a folder.`, hint: 'Pass the path of the app folder.' }
      }
      const top = await gitTopLevel({ ...ctx, cwd: path })
      return { kind: 'resolved', app: top === path ? { kind: 'repo', path, name: basename(path) } : { kind: 'folder', path, name: basename(path) } }
    }
    case 'github': {
      const parsed = parseGithubUrl(choice.url)
      if (!parsed) {
        return { kind: 'invalid', reason: 'Not a GitHub repository URL.', hint: 'Use https://github.com/<owner>/<repo>.' }
      }
      const appsDir = join(resolveHome(ctx), APPS_DIR)
      const dest = join(appsDir, parsed.name)
      if (existsSync(dest)) {
        return { kind: 'invalid', reason: `${dest} already exists.`, hint: `Pick it as a folder: ${dest}` }
      }
      mkdirSync(appsDir, { recursive: true })
      const got = (await hasGit(ctx))
        ? await cloneWithGit(ctx, parsed.cloneUrl, dest)
        : await downloadArchive(ctx, parsed.archiveUrl, dest)
      if (got.kind === 'failed') {
        return { kind: 'invalid', reason: got.reason, hint: 'Check the URL is a public repository.' }
      }
      return { kind: 'resolved', app: { kind: 'repo', path: dest, name: parsed.name } }
    }
    case 'running_url': {
      if (!URL.canParse(choice.url)) {
        return { kind: 'invalid', reason: 'Not a URL.', hint: 'Use e.g. http://localhost:3000.' }
      }
      const url = new URL(choice.url)
      if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.username || url.password) {
        return { kind: 'invalid', reason: 'The URL must be http(s) without credentials.', hint: 'Use e.g. http://localhost:3000.' }
      }
      if (!isLabOrigin(url.origin)) {
        const hint = 'Name its folder or its GitHub repository, and Kovo runs it in a lab.'
        return { kind: 'invalid', reason: `${url.origin} is not on this computer, and Kovo tests no live app.`, hint }
      }
      return { kind: 'resolved', app: { kind: 'url', origin: url.origin } }
    }
    case 'pick':
      return choice.pick.kind === 'url'
        ? resolveChoice(ctx, { kind: 'running_url', url: choice.pick.origin })
        : resolveChoice(ctx, { kind: 'folder', path: choice.pick.path })
    default:
      throw new Error(`Unknown app choice kind: ${JSON.stringify(/** @type {{kind?: unknown}} */ (choice).kind)}`)
  }
}
