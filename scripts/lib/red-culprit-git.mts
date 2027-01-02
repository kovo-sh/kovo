/**
 * find-red-culprit: what it reads from git. Nothing here touches a checkout, a branch or the index; taking a landing out of
 * the red head writes loose objects only, which `git gc` removes.
 */
import type { ExecResult } from './ci-heal-local-verify.mts'
import { type Commit, type Landing, type Line, lineOf } from './red-culprit-judge.mts'

export type Run = (
  cmd: string,
  args: readonly string[],
  opts?: { env?: NodeJS.ProcessEnv; timeout?: number },
) => ExecResult

/** GitHub or git gave no answer: ask again. */
export class NoAnswer extends Error {}

/** The same identity and time for every made-up commit, so the same content is the same commit. */
const MADE_UP = Object.fromEntries(
  ['AUTHOR', 'COMMITTER'].flatMap(who => [
    [`GIT_${who}_NAME`, 'find-red-culprit'],
    [`GIT_${who}_EMAIL`, 'find-red-culprit@localhost'],
    [`GIT_${who}_DATE`, '2000-01-01T00:00:00Z'],
  ]),
)

export type Revert =
  | { readonly kind: 'clean' | 'nothing_left' }
  | { readonly kind: 'conflict'; readonly files: readonly string[] }

export function repository(exec: Run, root: string) {
  const run = (args: readonly string[], exits: readonly number[] = [0]): ExecResult => {
    const env = { ...process.env, ...MADE_UP }
    const r = exec('git', ['-C', root, ...args], { env })
    if (r.childExit?.kind === 'exited' && exits.includes(r.code)) return r
    const why = r.stderr?.trim().split('\n').at(-1) || `exit ${r.code}`
    throw new NoAnswer(`git ${args[0]}: ${why}`)
  }
  const git = (...args: string[]): string => run(args).stdout.trim()
  const lines = (...args: string[]): string[] =>
    git(...args)
      .split('\n')
      .filter(Boolean)
  /** The tree of `onto` after `git revert` of a landing (a merge: back to its `parent`), and the files that conflict. */
  const takeOut = (landing: { sha: string; parent: string }, onto: string, ...how: string[]) => {
    const merge = ['merge-tree', '--write-tree', '--name-only', '--no-messages', ...how]
    const r = run([...merge, `--merge-base=${landing.sha}`, onto, landing.parent], [0, 1])
    const [tree, ...files] = r.stdout.split('\n').filter(Boolean)
    return { tree: tree!, files, isSame: tree === git('rev-parse', `${onto}^{tree}`) }
  }

  return {
    git,
    isAncestor: (sha: string, of: string) => git('rev-list', '-1', sha, `^${of}`) === '',

    landings(green: string, head: string): Line {
      const rows = lines('log', '--format=%H%x09%P%x09%s', `${green}..${head}`)
      const commits = rows.map((row): Commit => {
        const [sha, parents, ...subject] = row.split('\t')
        return { sha: sha!, parents: parents!.split(' '), subject: subject.join('\t') }
      })
      // Where a later commit changed the same lines, the red head's own stay: less is taken out, never anything else.
      const without = (sha: string, parent: string): string | null => {
        if (sha === head) return parent
        const { tree, isSame } = takeOut({ sha, parent }, head, '-X', 'ours')
        return isSame ? null : git('commit-tree', tree, '-p', head, '-m', `${head} without ${sha}`)
      }
      return lineOf(new Map(commits.map(c => [c.sha, c])), green, head, without)
    },

    /** The name `file` has on a commit: its own, or an earlier one that a landing since `green` renamed; else null. */
    nameOn(file: string, green: string, head: string): (sha: string) => string | null {
      const log = [
        'log',
        '--first-parent',
        '-m',
        '-M',
        '--diff-filter=R',
        '--name-status',
        '--format=',
      ]
      const renames = lines(...log, `${green}..${head}`).map(row => row.split('\t').slice(1))
      const names = [file]
      for (const name of names)
        // grows while it is read: a file can move twice
        for (const [from, to] of renames)
          if (to === name && !names.includes(from!)) names.push(from!)
      return sha => {
        const there = lines('ls-tree', '--name-only', sha, '--', ...names)
        return names.find(n => there.includes(n)) ?? null
      }
    },

    /** Why `head` may pass without `landing` although another break is the open one; null when nothing says so. */
    doubtOf(head: string, landing: Landing, nameOn: (sha: string) => string | null): string | null {
      const without = landing.without()!
      const [test, before] = [head, without].map(sha => git('rev-parse', `${sha}:${nameOn(sha)}`))
      if (test !== before) return 'it also changed the test file, so the failing case may be gone'
      const diff = (how: string, from: string, to: string) =>
        lines('diff', '--no-renames', '--name-only', `--diff-filter=${how}`, from, to)
      const deletedSince = diff('D', landing.sha, head)
      const back = diff('A', head, without).find(f => deletedSince.includes(f))
      return back ? `that also brings back ${back}, which a later landing deleted` : null
    },

    revertOn(main: string, landing: Landing): Revert {
      const { files, isSame } = takeOut(landing, main)
      if (files.length > 0) return { kind: 'conflict', files }
      return { kind: isSame ? 'nothing_left' : 'clean' }
    },
  }
}
