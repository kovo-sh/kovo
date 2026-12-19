/**
 * No-new-plans guard (public-repo hygiene, `plans/` removal step 1): the planning ledger lives only in the private
 * repo, so a branch may never ADD or MODIFY a path under the top-level `plans/` directory. Deleting `plans/` paths is
 * allowed. Now that step 2 deleted the legacy directory, ANY `plans/` path still tracked at `--head` also fails closed
 * (status `P`, present). Scope: `merge-base(--base, --head)..--head` plus, when `--head` is
 * `HEAD`, the index, the working tree, and untracked (non-ignored) files. Fails closed when git cannot read the range.
 *
 *   node scripts/check-no-new-plans.mts [--base main] [--head HEAD]
 */
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import type { StaticCheckContext } from './lib/static-program-cache.mts'

const PLANS_DIR = 'plans'

/**
 * One non-deletion change under `plans/` (`status` is git's `--name-status` letter: A, M, T, U, X, `?` untracked, or
 * `P` for a path still tracked at `--head`).
 */
type PlansChange = { readonly status: string; readonly path: string }

const isPlansPath = (path: string): boolean =>
  path === PLANS_DIR || path.startsWith(`${PLANS_DIR}/`)

function git(cwd: string, args: readonly string[]): string {
  const r = spawnSync('git', ['-C', cwd, '-c', 'core.quotePath=false', ...args], {
    encoding: 'utf8',
    maxBuffer: 256 << 20,
  })
  if (r.error || r.status !== 0)
    throw new Error(
      `git ${args.join(' ')} exited ${r.status}: ${r.error?.message ?? r.stderr.trim()}`,
    )
  return r.stdout
}

/** Parse `git diff --name-status --no-renames -z` output into `{status, path}` rows. */
function nameStatusRows(out: string): PlansChange[] {
  const parts = out.split('\0')
  const rows: PlansChange[] = []
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const status = parts[i]!
    if (status) rows.push({ status: status.slice(0, 1), path: parts[i + 1]! })
  }
  return rows
}

/** Every added / modified (any non-`D`) `plans/` path the range introduces; throws when git cannot read it. */
function plansChanges({
  cwd,
  base,
  head,
}: {
  cwd: string
  base: string
  head: string
}): PlansChange[] {
  const top = git(cwd, ['rev-parse', '--show-toplevel']).trim()
  const fork = git(top, ['merge-base', base, head]).trim()
  const diff = ['diff', '--name-status', '--no-renames', '--no-ext-diff', '-z']
  const rows = nameStatusRows(git(top, [...diff, fork, head, '--', `${PLANS_DIR}/`]))
  const tracked = git(top, ['ls-tree', '-r', '-z', '--name-only', head, '--', `${PLANS_DIR}/`])
  for (const path of tracked.split('\0').filter(Boolean))
    if (!rows.some(r => r.path === path && r.status !== 'D')) rows.push({ status: 'P', path })
  if (head === 'HEAD') {
    rows.push(...nameStatusRows(git(top, [...diff, fork, '--', `${PLANS_DIR}/`])))
    const untracked = git(top, [
      'ls-files',
      '--others',
      '--exclude-standard',
      '-z',
      '--',
      `${PLANS_DIR}/`,
    ])
    rows.push(
      ...untracked
        .split('\0')
        .filter(Boolean)
        .map(path => ({ status: '?', path })),
    )
  }
  const seen = new Map<string, PlansChange>()
  for (const row of rows) if (isPlansPath(row.path) && row.status !== 'D') seen.set(row.path, row)
  return [...seen.values()].sort((a, b) => a.path.localeCompare(b.path))
}

export function main(args: string[] = process.argv.slice(2), ctx?: StaticCheckContext): number {
  let values: { base: string; head: string }
  try {
    const options = {
      base: { type: 'string', default: 'main' },
      head: { type: 'string', default: 'HEAD' },
    } as const
    values = parseArgs({ args, options }).values
  } catch (err) {
    console.error(`check-no-new-plans: ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
  const cwd = ctx ? resolve(ctx.tree.root) : process.cwd()
  let changes: PlansChange[]
  try {
    changes = plansChanges({ cwd, ...values })
  } catch (err) {
    console.error(
      `check-no-new-plans: ERROR (fail closed): ${err instanceof Error ? err.message : String(err)}`,
    )
    return 1
  }
  if (changes.length === 0) {
    console.log(`check-no-new-plans: OK (${values.base}...${values.head})`)
    return 0
  }
  console.error(
    `check-no-new-plans: FAIL ${changes.length} added/modified ${PLANS_DIR}/ path(s); the planning ledger lives ` +
      `only in the private repo (delete every tracked ${PLANS_DIR}/ path)`,
  )
  for (const c of changes) console.error(`  FAIL ${c.status} ${c.path}`)
  return 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
