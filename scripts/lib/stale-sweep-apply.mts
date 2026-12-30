/**
 * stale-sweep-apply: writes one repo's plan as up to three commits on a new local branch.
 *
 * Built with git plumbing on a private index, on top of the `main` commit the plan was read from: no checkout, no
 * worktree, and no ref moves until the last step creates the branch (create-only, so an existing one is never reset).
 */
import { readFileSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { baselinesOf, dropBaselineEntries } from './stale-sweep-baselines.mts'
import { ARCHIVE_PATH } from './stale-sweep-callers.mts'
import { BEACON_HELPER, hasBeacon, withBeacon, withoutBeacon } from './stale-sweep-beacon.mts'
import type { Verdict } from './stale-sweep-plan.mts'
import type { SyntaxOf } from './stale-sweep-syntax.mts'
import { git, gitText, type SweptRepo } from './stale-sweep-sources.mts'

export const ARCHIVE_HEADER = 'path | last-used | sha | purpose\n--- | --- | --- | ---\n'

export interface ApplyResult {
  /** Null when the plan needed no commit. */
  readonly branch: string | null
  readonly commits: readonly { readonly sha: string; readonly subject: string }[]
  /** Scripts with no safe place for a beacon line; they stay unwatched. */
  readonly unplantable: readonly string[]
}

/** The script's first comment (or docstring) line, as one archive table cell. */
export function purposeOf(text: string): string {
  for (const line of withoutBeacon(text).split('\n')) {
    if (line.startsWith('#!')) continue
    const comment = /^\s*(?:\/\*\*?|\*(?!\/)|\/\/|#|"""|''')\s*(.*?)\s*(?:\*\/|"""|''')?\s*$/.exec(
      line,
    )?.[1]
    if (comment && !comment.startsWith('@')) return comment.replaceAll('|', '/')
  }
  return '(no comment)'
}

export function applyPlan(
  repo: SweptRepo,
  plan: readonly Verdict[],
  now: number,
  syntax: SyntaxOf,
): ApplyResult {
  const { root, head, files, modes } = repo
  const branch = `agents/stale-scripts-${new Date(now).toISOString().slice(0, 10).replaceAll('-', '')}`
  const ref = `refs/heads/${branch}`
  if (gitText(root, ['for-each-ref', ref]))
    throw new Error(`${repo.name}: ${branch} already exists`)

  const index = join(
    resolve(root, gitText(root, ['rev-parse', '--git-dir'])),
    `stale-sweep-${process.pid}.index`,
  )
  const env = { ...process.env, GIT_INDEX_FILE: index }
  const commits: { sha: string; subject: string }[] = []
  let parent = head
  /** Commit `edits` (path -> new text, null = delete) when they change the tree. */
  const commit = (subject: string, edits: ReadonlyMap<string, string | null>): string => {
    const info = [...edits].map(([path, text]) => {
      if (text === null) return `0 ${'0'.repeat(head.length)}\t${path}\0`
      const blob = gitText(root, ['hash-object', '-w', '--stdin'], text)
      return `${modes.get(path) ?? '100644'} ${blob}\t${path}\0`
    })
    if (info.length === 0) return parent
    git(root, ['update-index', '-z', '--index-info'], info.join(''), env)
    const tree = gitText(root, ['write-tree'], '', env)
    if (tree === gitText(root, ['rev-parse', `${parent}^{tree}`])) return parent
    parent = gitText(root, ['commit-tree', tree, '-p', parent, '-F', '-'], `${subject}\n`)
    commits.push({ sha: parent, subject })
    return parent
  }

  try {
    git(root, ['read-tree', head], '', env)

    const beacons = new Map<string, string | null>()
    const unplantable: string[] = []
    // A repo that already has the helper gets the current copy; an identical one is no change.
    let needsHelper = files.has(BEACON_HELPER)
    for (const verdict of plan) {
      if (verdict.state === 'due' || verdict.beacon === 'none') continue
      const text = files.get(verdict.path)!
      if (verdict.beacon === 'remove') {
        beacons.set(verdict.path, withoutBeacon(text))
        continue
      }
      const planted = withBeacon(
        repo.name,
        verdict.path,
        text,
        syntax(repo, verdict.path).beaconLine,
      )
      if (planted === null || !hasBeacon(planted)) unplantable.push(verdict.path)
      else {
        beacons.set(verdict.path, planted)
        needsHelper ||= !/\.(?:sh|py)$/.test(verdict.path)
      }
    }
    if (needsHelper)
      beacons.set(
        BEACON_HELPER,
        readFileSync(join(import.meta.dirname, 'script-beacon.mts'), 'utf8'),
      )
    commit('chore(stale-scripts): update stale-watch beacons', beacons)

    const due = plan.filter(v => v.state === 'due')
    const deletions = new Map<string, string | null>()
    const gone = new Set(due.flatMap(({ path, also }) => [path, ...also]))
    for (const path of gone) deletions.set(path, null)
    for (const [path, text] of baselinesOf(files)) {
      const pruned = dropBaselineEntries(text, gone).text
      if (pruned !== text) deletions.set(path, pruned)
    }
    const deleted = commit(
      'chore(stale-scripts): delete scripts with no caller and no recent use',
      deletions,
    )

    if (due.length > 0) {
      const archive = files.get(ARCHIVE_PATH) ?? ARCHIVE_HEADER
      const rows = due.map(({ path, lastUsed, watchedSince, also }) => {
        const purpose = [purposeOf(files.get(path)!)]
        if (also.length > 0) purpose.push(`(also: ${also.join(', ')})`)
        return `${path} | ${lastUsed ?? `none since ${watchedSince}`} | ${deleted} | ${purpose.join(' ')}\n`
      })
      commit(
        'chore(stale-scripts): archive the deleted scripts',
        new Map([[ARCHIVE_PATH, archive.replace(/\n*$/, '\n') + rows.join('')]]),
      )
    }
    if (commits.length > 0) git(root, ['update-ref', ref, parent, '0'.repeat(head.length)])
    return { branch: commits.length > 0 ? branch : null, commits, unplantable }
  } finally {
    rmSync(index, { force: true })
  }
}
