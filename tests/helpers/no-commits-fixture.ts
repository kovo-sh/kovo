/** Real-git fixture for the no-commits outcome tests: `main` at `base` (src/a.ts) and `agents/feat` branched there. */
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { NoCommitsDeps, NoCommitsJob } from '../../scripts/lib/no-commits-outcome.mts'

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

export interface NoCommitsFixture {
  readonly root: string
  readonly repo: string
  readonly base: string
  readonly deps: NoCommitsDeps
  /** A brief file declaring `manifest` as its `## Deliverable Check` (null = no manifest). */
  brief(manifest: object | null): string
  job(promptFile: string | null, lease: readonly string[] | null): NoCommitsJob
  dispose(): void
}

export function noCommitsFixture(): NoCommitsFixture {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-no-commits-')))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  sh(repo, 'init', '-q', '-b', 'main')
  const base = commit(repo, 'src/a.ts', 'export const a = 1\n', 'init')
  sh(repo, 'branch', 'agents/feat')
  let n = 0
  return {
    root,
    repo,
    base,
    deps: {
      repoRoot: repo,
      git,
      // Pool off: the checks run here whatever registry the test host has.
      env: { KOVO_TMPDIR: join(root, 'kovo-tmp'), KOVO_POOL_OFF: '1' },
      inLease: fileInLease,
      say: () => {},
      runHeavy: () => {
        throw new Error('pool off: nothing is offloaded')
      },
    },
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
    dispose: () => rmSync(root, { recursive: true, force: true }),
  }
}
