#!/usr/bin/env node
// @keep-rare: weekly sweep started by the operator or a routine outside this repo
/**
 * stale-script-sweep: retires scripts nobody calls. It first plants a one-line usage beacon; when the script
 * then sits on `main` unedited for a whole window and no host logged a run in it, it is deleted and archived.
 *
 *   node scripts/stale-script-sweep.mts [--repo <path>]... [--system-dir <dir>]... [--json] [--apply]
 *
 *   --repo        a checkout to sweep (repeatable; default: this one). Callers and docs are searched across all of them,
 *                 so always pass every sibling repo, also with --apply.
 *   --system-dir  search these directories instead of the user's systemd units, crontab and ~/.local/bin (repeatable)
 *   --apply       commit each repo's plan to a new local branch agents/stale-scripts-<yyyymmdd>; never pushes, merges or
 *                 touches main. Needs an explicit --repo.
 *
 * States: `watch` (beacon planned or running), `due` (deleted by --apply), `held` (kept, with the reason), `unwatch`
 * (gained a caller or `@keep-rare`: its beacon is removed). Everything is read from the committed `main` of each repo.
 * Policy: lib/stale-sweep-plan.mts. Caller rules: lib/stale-sweep-callers.mts.
 * A host without a parser has the files parsed on a pool node (lib/stale-sweep-syntax.mts); no answer is exit 1.
 * Exit: 0 ok | 1 a repo, registry, git or pool step failed | 2 bad usage.
 */
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { applyPlan, type ApplyResult } from './lib/stale-sweep-apply.mts'
import { hasBeacon } from './lib/stale-sweep-beacon.mts'
import { findCallers } from './lib/stale-sweep-callers.mts'
import { readSyntax } from './lib/stale-sweep-syntax.mts'
import { planRepo, type Verdict } from './lib/stale-sweep-plan.mts'
import {
  readLedgers,
  readRepo,
  readSystem,
  watchStarts,
  type HostLedger,
} from './lib/stale-sweep-sources.mts'

interface LeaseLib {
  activeLeases: (
    repo: string,
    env: NodeJS.ProcessEnv,
  ) => { activeLeaseFiles: string[]; activeLeaseFilesTruncated: boolean }
}
// Computed specifier: the untyped `.mjs` sibling (single-read-diet-gate's lease reader) is typed by the interface above.
const { activeLeases } = (await import(
  new URL('./bug-hunt-gate.mjs', import.meta.url).href
)) as LeaseLib

interface RepoReport {
  readonly repo: string
  readonly head: string
  readonly verdicts: readonly Verdict[]
  readonly applied: ApplyResult | null
}

const STATES = ['watch', 'due', 'held', 'unwatch'] as const
const inState = <S extends Verdict['state']>(verdicts: readonly Verdict[], state: S) =>
  verdicts.filter((v): v is Extract<Verdict, { state: S }> => v.state === state)

function describe(verdict: Verdict): string {
  switch (verdict.state) {
    case 'watch':
      return `${verdict.path}  (${verdict.dueAt === null ? 'beacon to plant' : `due ${verdict.dueAt}`})`
    case 'due':
      return [verdict.path, ...verdict.also.map(t => `+ ${t}`)].join('  ')
    case 'held':
      return `${verdict.path}  held:${verdict.reasons.join('; ')}`
    case 'unwatch':
      return `${verdict.path}  (${verdict.reason})`
    default:
      throw new Error(`unknown verdict ${String(verdict satisfies never)}`)
  }
}

function render(reports: readonly RepoReport[], ledgers: readonly HostLedger[]): string {
  const lines = ledgers.map(l =>
    l.kind === 'read'
      ? `ledger ${l.host}: ${l.rows.length} row(s)`
      : `ledger ${l.host}: UNREADABLE (${l.reason}); nothing can be deleted`,
  )
  for (const { repo, head, verdicts, applied } of reports) {
    lines.push('', `${repo} @ ${head.slice(0, 12)}`)
    for (const state of STATES) {
      const group = inState(verdicts, state)
      lines.push(`  ${state}: ${group.length}`, ...group.map(v => `    ${describe(v)}`))
    }
    if (applied === null) continue
    lines.push(applied.branch ? `  branch ${applied.branch}` : '  nothing to commit')
    lines.push(...applied.commits.map(c => `    ${c.sha.slice(0, 12)} ${c.subject}`))
    lines.push(...applied.unplantable.map(p => `    no safe place for a beacon: ${p}`))
  }
  return `${lines.join('\n')}\n`
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  let values
  try {
    values = parseArgs({
      args: [...argv],
      options: {
        repo: { type: 'string', multiple: true },
        'system-dir': { type: 'string', multiple: true },
        json: { type: 'boolean', default: false },
        apply: { type: 'boolean', default: false },
      },
    }).values
    if (values.apply && !values.repo) throw new Error('--apply needs an explicit --repo <path>')
  } catch (err) {
    process.stderr.write(`stale-script-sweep: ${(err as Error).message}\n`)
    return 2
  }
  try {
    const now = Date.now()
    const repos = (values.repo ?? [resolve(import.meta.dirname, '..')]).map(readRepo)
    const names = new Set(repos.map(r => r.name))
    if (names.size !== repos.length) throw new Error('two --repo checkouts share one repo name')
    const system = readSystem(values['system-dir'] ?? [], process.env)
    const ledgers = readLedgers(process.env)
    const syntax = readSyntax(repos)
    const callers = findCallers(repos, system.texts, syntax)

    const plans = repos.map(repo => {
      const facts = callers.get(repo.name)!
      const beaconed = [...facts.keys()].filter(path => hasBeacon(repo.files.get(path)!))
      const leases = activeLeases(repo.root, process.env)
      const verdicts = planRepo({
        repo: repo.name,
        sweptRepos: names,
        files: repo.files,
        callers: facts,
        beaconed: new Set(beaconed),
        watchStarts: watchStarts(repo, beaconed),
        ledgers,
        systemProblems: system.problems,
        leases: leases.activeLeaseFilesTruncated ? null : new Set(leases.activeLeaseFiles),
        now,
      })
      return { repo, verdicts }
    })
    const reports = plans.map(({ repo, verdicts }) => ({
      repo: repo.name,
      head: repo.head,
      verdicts,
      applied: values.apply ? applyPlan(repo, verdicts, now, syntax) : null,
    }))
    if (values.json) {
      const json = reports.map(({ verdicts, ...rest }) => ({
        ...rest,
        ...Object.fromEntries(STATES.map(state => [state, inState(verdicts, state)])),
      }))
      process.stdout.write(`${JSON.stringify({ ledgers, repos: json }, null, 2)}\n`)
    } else process.stdout.write(render(reports, ledgers))
    return 0
  } catch (err) {
    process.stderr.write(`stale-script-sweep: ${(err as Error).message}\n`)
    return 1
  }
}

if (import.meta.main) process.exitCode = main()
