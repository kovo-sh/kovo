/**
 * Per-process cached git fixture templates (`makeFixtureRepo`).
 *
 * Every template is built ONCE per test process (node --test runs each file in its own process) in a process-scoped
 * temp dir, by real `git` subprocesses with a hermetic env (no ambient `GIT_*`, fixed author/committer dates so the
 * initial commit hash is reproducible). Each test then gets its own copy via `cpSync` instead of spawning
 * `git init` / `git config` / `git commit` again. The template dir is removed on process exit; the copies live
 * wherever the caller points them, so the caller's existing temp-dir cleanup keeps owning them.
 *
 * Parity with a freshly `git init`-ed twin (tree + commit hash, `git fsck`) is pinned by
 * `tests/git-and-store-fixture-templates.test.ts`.
 */
import childProcess, { execFileSync, type SpawnOptions } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { runCliInProcess, type CliMain } from './run-cli-in-process.ts'

export type GitFixtureTemplateId = 'empty-main' | 'initial-commit' | 'bare-origin-and-worktree'

export interface GitFixtureIdentity {
  readonly name: string
  readonly email: string
}

/** Author/committer of template commits (templates carry NO repo-level `[user]` unless a copy asks for one). */
export const FIXTURE_GIT_IDENTITY: GitFixtureIdentity = {
  name: 'Kovo Fixture',
  email: 'fixture@example.invalid',
}
/** Fixed author/committer date for template commits, so `initial-commit` has a stable commit hash. */
export const FIXTURE_GIT_DATE = '2000-01-01T00:00:00Z'
export const FIXTURE_INITIAL_FILE = 'README.md'
export const FIXTURE_INITIAL_CONTENT = 'fixture\n'
export const FIXTURE_INITIAL_MESSAGE = 'init'

/** Destination paths per template: single-repo templates need `repo`; the origin template also needs `origin`. */
export type GitFixtureTargets = {
  readonly 'empty-main': { readonly repo: string; readonly identity?: GitFixtureIdentity }
  readonly 'initial-commit': { readonly repo: string; readonly identity?: GitFixtureIdentity }
  readonly 'bare-origin-and-worktree': {
    readonly repo: string
    readonly origin: string
    readonly identity?: GitFixtureIdentity
  }
}

export type GitFixtureRepo =
  | { readonly templateId: 'empty-main'; readonly repo: string }
  | { readonly templateId: 'initial-commit'; readonly repo: string; readonly head: string }
  | {
      readonly templateId: 'bare-origin-and-worktree'
      readonly repo: string
      readonly origin: string
      readonly head: string
    }

type FixtureRepoFor<T extends GitFixtureTemplateId> = Extract<GitFixtureRepo, { templateId: T }>

/**
 * Process env minus every ambient `GIT_*` (e.g. `GIT_DIR` exported by a hook running this suite) and minus the
 * operator's global/system git config, so a host `init.templateDir` / hook template never leaks into fixtures.
 */
export function hermeticFixtureGitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const key of Object.keys(env)) if (key.startsWith('GIT_')) delete env[key]
  env.GIT_CONFIG_NOSYSTEM = '1'
  env.GIT_CONFIG_GLOBAL = '/dev/null'
  env.GIT_AUTHOR_DATE = FIXTURE_GIT_DATE
  env.GIT_COMMITTER_DATE = FIXTURE_GIT_DATE
  return env
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', ['-c', 'commit.gpgsign=false', ...args], {
    cwd,
    env: hermeticFixtureGitEnv(),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()
}

/** `git init -b main` (+ optional repo-level identity): the exact steps a fresh twin runs (shared by the parity test). */
export function initFixtureRepoWithGit(repo: string, identity?: GitFixtureIdentity): void {
  mkdirSync(repo, { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  if (identity === undefined) return
  git(repo, 'config', 'user.name', identity.name)
  git(repo, 'config', 'user.email', identity.email)
}

/** One commit of `README.md` on `main`, deterministic under `hermeticFixtureGitEnv`. Returns the commit hash. */
export function commitInitialFixtureFileWithGit(repo: string): string {
  writeFileSync(join(repo, FIXTURE_INITIAL_FILE), FIXTURE_INITIAL_CONTENT)
  git(repo, 'add', FIXTURE_INITIAL_FILE)
  const id = FIXTURE_GIT_IDENTITY
  git(
    repo,
    '-c',
    `user.name=${id.name}`,
    '-c',
    `user.email=${id.email}`,
    'commit',
    '-q',
    '-m',
    FIXTURE_INITIAL_MESSAGE,
  )
  return git(repo, 'rev-parse', 'HEAD')
}

/** A built template is the same discriminated record a copy returns, pointing at the template's own paths. */
type BuiltTemplate = GitFixtureRepo

let templateRoot: string | null = null
const built = new Map<GitFixtureTemplateId, BuiltTemplate>()

function processTemplateRoot(): string {
  if (templateRoot !== null) return templateRoot
  const dir = mkdtempSync(join(tmpdir(), `kovo-git-tpl-${process.pid}-`))
  templateRoot = dir
  process.once('exit', () => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function buildTemplate(templateId: GitFixtureTemplateId): BuiltTemplate {
  const dir = join(processTemplateRoot(), templateId)
  const repo = join(dir, 'repo')
  switch (templateId) {
    case 'empty-main':
      initFixtureRepoWithGit(repo)
      return { templateId, repo }
    case 'initial-commit':
      initFixtureRepoWithGit(repo)
      return { templateId, repo, head: commitInitialFixtureFileWithGit(repo) }
    case 'bare-origin-and-worktree': {
      const seed = join(dir, 'seed')
      const origin = join(dir, 'origin.git')
      initFixtureRepoWithGit(seed)
      const head = commitInitialFixtureFileWithGit(seed)
      git(dir, 'clone', '-q', '--bare', seed, origin)
      rmSync(seed, { recursive: true, force: true })
      git(dir, 'clone', '-q', origin, repo)
      return { templateId, repo, origin, head }
    }
    default: {
      const unreachable: never = templateId
      throw new Error(`unknown git fixture template: ${String(unreachable)}`)
    }
  }
}

function template(templateId: GitFixtureTemplateId): BuiltTemplate {
  const cached = built.get(templateId)
  if (cached) return cached
  const fresh = buildTemplate(templateId)
  built.set(templateId, fresh)
  return fresh
}

function assertEmptyDestination(dest: string): void {
  if (existsSync(dest) && readdirSync(dest).length > 0) {
    throw new Error(`makeFixtureRepo: destination is not empty: ${dest}`)
  }
}

function copyInto(source: string, dest: string): void {
  assertEmptyDestination(dest)
  cpSync(source, dest, { recursive: true, verbatimSymlinks: true })
}

/** Replace a literal in a copied git config (absolute template paths) without spawning git. */
function rewriteConfig(gitDir: string, from: string, to: string): void {
  const path = join(gitDir, 'config')
  const text = readFileSync(path, 'utf8')
  if (!text.includes(from)) throw new Error(`makeFixtureRepo: ${path} lacks expected entry ${from}`)
  writeFileSync(path, text.split(from).join(to))
}

/** Append a repo-level `[user]` block (what `git config user.name/user.email` writes) without spawning git. */
function appendIdentity(gitDir: string, identity: GitFixtureIdentity): void {
  for (const value of [identity.name, identity.email]) {
    if (/[\n"\\]/.test(value))
      throw new Error(`makeFixtureRepo: unsupported identity value ${JSON.stringify(value)}`)
  }
  appendFileSync(
    join(gitDir, 'config'),
    `[user]\n\tname = ${identity.name}\n\temail = ${identity.email}\n`,
  )
}

/**
 * Copy the cached `templateId` repo into `targets.repo` (must be absent or an empty dir). The returned record is
 * discriminated by `templateId`; commit-bearing templates carry the (deterministic) `head` hash.
 */
export function makeFixtureRepo<T extends GitFixtureTemplateId>(
  templateId: T,
  targets: GitFixtureTargets[T],
): FixtureRepoFor<T> {
  assertEmptyDestination(targets.repo)
  const tpl = template(templateId)
  copyInto(tpl.repo, targets.repo)
  if (targets.identity !== undefined) appendIdentity(join(targets.repo, '.git'), targets.identity)
  const result: GitFixtureRepo = (() => {
    switch (tpl.templateId) {
      case 'empty-main':
        return { templateId: tpl.templateId, repo: targets.repo }
      case 'initial-commit':
        return { templateId: tpl.templateId, repo: targets.repo, head: tpl.head }
      case 'bare-origin-and-worktree': {
        if (!('origin' in targets))
          throw new Error('makeFixtureRepo: origin template needs an origin path')
        copyInto(tpl.origin, targets.origin)
        rewriteConfig(
          join(targets.repo, '.git'),
          `url = ${tpl.origin}\n`,
          `url = ${targets.origin}\n`,
        )
        return {
          templateId: tpl.templateId,
          repo: targets.repo,
          origin: targets.origin,
          head: tpl.head,
        }
      }
      default: {
        const unreachable: never = tpl
        throw new Error(`unknown git fixture template: ${JSON.stringify(unreachable)}`)
      }
    }
  })()
  return result as FixtureRepoFor<T>
}

/** A commit in a fast-import stream. Lengths are UTF-8 bytes, including any final newline in the file. */
export function fixtureCommit(
  branch: string,
  message: string,
  files: Readonly<Record<string, string>>,
  { from, mark }: { from?: string; mark?: number } = {},
): string {
  const data = (body: string) => `data ${Buffer.byteLength(body)}\n${body}\n`
  const { name, email } = FIXTURE_GIT_IDENTITY
  return [
    `commit refs/heads/${branch}\n`,
    mark === undefined ? '' : `mark :${mark}\n`,
    `committer ${name} <${email}> ${Date.parse(FIXTURE_GIT_DATE) / 1000} +0000\n`,
    data(message + '\n'),
    from === undefined ? '' : `from ${from}\n`,
    ...Object.entries(files).map(
      ([path, body]) => `M 100644 inline ${JSON.stringify(path)}\n${data(body)}`,
    ),
    '\n',
  ].join('')
}

function fastImport(repo: string, stream: string, ...args: string[]): string {
  // Keep small imports packed, otherwise Git starts a fourth process (unpack-objects).
  return execFileSync(
    'git',
    ['-c', 'fastimport.unpackLimit=0', 'fast-import', '--quiet', '--done', ...args],
    {
      cwd: repo,
      env: hermeticFixtureGitEnv(),
      input: stream,
      encoding: 'utf8',
    },
  ).trim()
}

/** Create one branch just before enqueue, without touching the current index or working tree. */
export function importFixtureBranch(
  repo: string,
  base: string,
  branch: string,
  message: string,
  files: Readonly<Record<string, string>>,
): string {
  const commit = fixtureCommit(branch, message, files, { from: base, mark: 1 })
  return fastImport(repo, commit + 'get-mark :1\ndone\n')
}

type ImportedRepo = { repo: string; marks: ReadonlyMap<number, string> }
const imported = new Map<string, ImportedRepo>()

/** Copy a deterministic fast-import history ending in "done". Only copies may register linked worktrees. */
export function fastImportRepo(stream: string, dest: string): ImportedRepo {
  assertEmptyDestination(dest)
  const key = createHash('sha256').update(stream).digest('hex')
  let template = imported.get(key)
  if (!template) {
    const dir = mkdtempSync(join(processTemplateRoot(), 'import-'))
    const repo = join(dir, 'repo')
    initFixtureRepoWithGit(repo)
    const gitDir = join(repo, '.git')
    appendIdentity(gitDir, FIXTURE_GIT_IDENTITY)
    appendFileSync(
      join(gitDir, 'config'),
      '[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n[commit]\n\tgpgsign = false\n',
    )
    const path = join(dir, 'marks')
    fastImport(repo, stream, `--export-marks=${path}`)
    const marks = new Map<number, string>()
    for (const line of readFileSync(path, 'utf8').split('\n')) {
      if (!line) continue
      const match = /^:(\d+) ([0-9a-f]+)$/.exec(line)
      if (!match) throw new Error(`Invalid fast-import mark: ${line}`)
      marks.set(Number(match[1]), match[2])
    }
    template = { repo, marks }
    imported.set(key, template)
  }
  copyInto(template.repo, dest)
  // The index caches inode and timestamps. Materialize it on the copy so read-tree can fast-forward edited files.
  if (existsSync(join(dest, '.git/refs/heads/main')))
    git(dest, 'read-tree', '-u', '--reset', 'HEAD')
  return { repo: dest, marks: new Map(template.marks) }
}

/**
 * Run the daemon in the fixture. spawnGroup inherits fd 2, which bypasses runCliInProcess's JS
 * stderr capture. Pipe that descriptor through the scoped writer for the real children in this repo.
 * Install and restore inside the serialized CLI scope so concurrent fixtures never swap each other's IO.
 */
export function runFixtureDaemon(
  main: CliMain,
  argv: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
) {
  return runCliInProcess(
    async args => {
      signal.throwIfAborted()
      const spawn = childProcess.spawn
      childProcess.spawn = new Proxy(spawn, {
        apply(target, receiver, params) {
          const options: SpawnOptions | undefined = params[2]
          const stdio = options?.stdio
          if (
            options?.cwd !== cwd ||
            !Array.isArray(stdio) ||
            stdio.length !== 3 ||
            stdio[0] !== 'ignore' ||
            stdio[1] !== 'pipe' ||
            stdio[2] !== 'inherit'
          )
            return Reflect.apply(target, receiver, params)
          const child = spawn(params[0], params[1], {
            ...options,
            signal,
            stdio: ['ignore', 'pipe', 'pipe'],
          })
          child.stderr.setEncoding('utf8').on('data', chunk => process.stderr.write(chunk))
          return child
        },
      })
      try {
        syncBuiltinESMExports()
        const code = await main(args)
        signal.throwIfAborted()
        return code
      } finally {
        childProcess.spawn = spawn
        syncBuiltinESMExports()
      }
    },
    argv,
    { cwd, env },
  )
}
