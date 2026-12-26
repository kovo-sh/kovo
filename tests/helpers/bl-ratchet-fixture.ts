/**
 * Real git repos for `scripts/check-bl-heuristic-ratchet.mts`: the ratchet has no totals file, so every fixture is a
 * base commit (`origin/main`) plus the commits judged against it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'

export const BL_RATCHET = join(
  import.meta.dirname,
  '../../scripts/check-bl-heuristic-ratchet.mts',
)
const { KOVO_GATE_BASE_REF: _base, KOVO_CURRENT_WAVE: _wave, ...INHERITED } = process.env
/** No inherited base, and no shared findings store. */
const ENV = { ...INHERITED, KOVO_STATIC_CHECK_CACHE: 'off' }

/** A module with `n` regex-hit lines (one regex literal per line). */
export const regexes = (n: number, tag = 'tok') =>
  Array.from({ length: n }, (_, i) => `export const ${tag}${i} = /${tag}${i}x/\n`).join('') ||
  'export {}\n'

/** Repo-relative path -> text; `null` deletes the file. */
export type Tree = Readonly<Record<string, string | null>>

export interface BlRepo {
  readonly dir: string
  readonly git: (...args: string[]) => string
  readonly write: (tree: Tree) => void
  /** Write `tree` and commit everything; the new HEAD sha. */
  readonly commit: (tree: Tree, msg?: string) => string
  /** Point `origin/main` at `rev` (what `git fetch` would do). */
  readonly fetchMain: (rev?: string) => void
  readonly ratchet: (
    args?: readonly string[],
    env?: Readonly<Record<string, string>>,
  ) => { status: number | null; stdout: string; stderr: string }
}

export function blRepoAt(dir: string): BlRepo {
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      ...{ cwd: dir, env: ENV, encoding: 'utf8' },
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (tree: Tree) => {
    for (const [rel, text] of Object.entries(tree)) {
      if (text === null) {
        rmSync(join(dir, rel))
        continue
      }
      mkdirSync(dirname(join(dir, rel)), { recursive: true })
      writeFileSync(join(dir, rel), text)
    }
  }
  return {
    dir,
    git,
    write,
    commit(tree, msg = 'edit') {
      write(tree)
      git('add', '-A')
      git('commit', '-q', '--allow-empty', '-m', msg)
      return git('rev-parse', 'HEAD')
    },
    fetchMain: (rev = 'main') => void git('update-ref', 'refs/remotes/origin/main', rev),
    ratchet: (args = [], env = {}) =>
      spawnSync(process.execPath, [BL_RATCHET, ...args], {
        ...{ cwd: dir, env: { ...ENV, ...env }, encoding: 'utf8', timeout: 60_000 },
      }),
  }
}

/** A repo whose `main` = `origin/main` holds `base`, checked out on a fresh branch `agents/x`. */
export function blRepo(t: TestContext, base: Tree): BlRepo {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-bl-ratchet-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = blRepoAt(dir)
  repo.git('init', '-q', '-b', 'main')
  repo.commit(base, 'base')
  repo.fetchMain()
  repo.git('checkout', '-qb', 'agents/x')
  return repo
}

/** Make the files already in `dir` the base (`origin/main`), judged from an empty commit on top. */
export function commitAsMain(dir: string): BlRepo {
  const repo = blRepoAt(dir)
  repo.git('init', '-q', '-b', 'main')
  repo.commit({}, 'base')
  repo.fetchMain()
  repo.commit({}, 'branch')
  return repo
}
