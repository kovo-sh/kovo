/** Real-git fixture for the no-commits outcome tests: `main` at `base` (src/a.ts) and `agents/feat` branched there. */
import { execFileSync, spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  NoCommitsDeps,
  NoCommitsJob,
  NoCommitsOutcome,
} from '../../scripts/lib/no-commits-outcome.mts'
import { execFileAsync } from './spawn-async.ts'

/** The real lease glob matcher job-done passes (`kovo-dispatch-greening.mjs` ships no type declarations). */
export const { fileInLease } = (await import(
  new URL('../../scripts/lib/kovo-dispatch-greening.mjs', import.meta.url).href
)) as { fileInLease: (file: string, lease: readonly string[]) => boolean }

const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.test',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.test',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/**
 * The runner's shared V8 bytecode cache (run-fast-tests.sh), for children spawned with a hand-built env: without it every
 * checker / dispatcher child compiles its whole module graph again. Undefined (runner opted out) stays unset.
 */
export const COMPILE_CACHE_ENV = { NODE_COMPILE_CACHE: process.env.NODE_COMPILE_CACHE }

export const sh = (cwd: string, ...args: string[]): string =>
  execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV },
  }).trim()

const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV },
  })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim() }
}

export function commit(repo: string, rel: string, body: string, msg: string): string {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', msg)
  return sh(repo, 'rev-parse', 'HEAD')
}

let template: { readonly repo: string; readonly base: string } | null = null

/** Real git repo at `repo` (absent before): `main` at the returned base sha, `agents/feat` branched there. */
export function seedBaseRepo(repo: string): string {
  if (!template) {
    // Built by real git once per process, never written again: every fixture is its own full copy.
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-no-commits-template-')))
    process.once('exit', () => rmSync(dir, { recursive: true, force: true }))
    sh(dir, 'init', '-q', '-b', 'main')
    const base = commit(dir, 'src/a.ts', 'export const a = 1\n', 'init')
    sh(dir, 'branch', 'agents/feat')
    template = { repo: dir, base }
  }
  cpSync(template.repo, repo, { recursive: true })
  return template.base
}

export interface NoCommitsFixture {
  readonly root: string
  readonly repo: string
  readonly base: string
  readonly deps: NoCommitsDeps
  /** A brief file declaring `manifest` as its `## Deliverable Check` (null = no manifest). */
  brief(manifest: object | null): string
  job(promptFile: string | null, lease: readonly string[] | null): NoCommitsJob
  /** An independent fixture on a full copy of this one's repo as it is now (same shas). */
  copy(): NoCommitsFixture
  dispose(): void
}

/** A registry whose `local` is open: the checks run here whatever registry the test host has. */
export const OPEN_REGISTRY = JSON.stringify({ nodes: ['local'] })

/** The classifier deps of the fixture at `root` (repo at `<root>/repo`). */
export const fixtureDeps = (root: string): NoCommitsDeps => ({
  repoRoot: join(root, 'repo'),
  git,
  env: {
    ...COMPILE_CACHE_ENV,
    ...{ KOVO_TMPDIR: join(root, 'kovo-tmp'), KOVO_COMPUTE_POOL: OPEN_REGISTRY },
  },
  inLease: fileInLease,
  say: () => {},
  runHeavy: () => {
    throw new Error('the local node is open: nothing is offloaded')
  },
})

export interface AsideClaim {
  readonly root: string
  readonly job: NoCommitsJob
  readonly text: string
  readonly env: NoCommitsDeps['env']
}

const CLASSIFY_CHILD = fileURLToPath(new URL('./no-commits-classify-child.ts', import.meta.url))

/** `classifyNoCommits` in its own process, bound to the test `t`: claims on separate fixtures run side by side. */
export async function classifyAside(
  t: Pick<TestContext, 'after' | 'signal'>,
  claim: AsideClaim,
): Promise<NoCommitsOutcome> {
  const out = await execFileAsync(t, process.execPath, [CLASSIFY_CHILD], {
    cwd: claim.root,
    signal: t.signal,
    input: JSON.stringify(claim),
  })
  return JSON.parse(out) as NoCommitsOutcome
}

export function noCommitsFixture(): NoCommitsFixture {
  return fixtureOn(seedBaseRepo)
}

function fixtureOn(seed: (repo: string) => string): NoCommitsFixture {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-no-commits-')))
  const repo = join(root, 'repo')
  const base = seed(repo)
  let n = 0
  return {
    root,
    repo,
    base,
    deps: fixtureDeps(root),
    brief(manifest) {
      const p = join(root, `brief-${(n += 1)}.md`)
      const block = manifest
        ? `\n## Deliverable Check\n\n\`\`\`json\n${JSON.stringify(manifest)}\n\`\`\`\n`
        : ''
      writeFileSync(p, `# Stream: feat\n\nDo the thing.\n${block}`)
      return p
    },
    job: (promptFile, lease) => ({
      branch: 'agents/feat',
      baseSha: base,
      promptFile,
      lease,
      alreadyFixedAfterSha: null,
    }),
    copy: () =>
      fixtureOn(to => {
        cpSync(repo, to, { recursive: true })
        return base
      }),
    dispose: () => rmSync(root, { recursive: true, force: true }),
  }
}
