#!/usr/bin/env node
/**
 * kovo-gate-override.mts — record an auditable `handoff_override` receipt for a stale / non-repro brief rule.
 *
 *   node scripts/kovo-gate-override.mts --rule-id <id> --reason <stale_path|wrong_premise|non_repro|env_unavailable>
 *     --evidence "<exact proof>" [--repo <dir>]
 *
 * Writes the gitignored `.kovo/gate-override.json` (tmp + rename) after validating it against the dispatched brief's
 * `## Deliverable Check` ($KOVO_WORKER_BRIEF, when set): `rule_id` must be an `exit_commands[].id`, `must_exist:<i>`,
 * `must_not_exist:<i>`, or `brief`. kovo-dispatch then preserves the branch + commits, never auto-merges, and settles
 * the job `state=handoff_override` for coordinator review (scripts/lib/gate-override.mts). Never commit the receipt.
 * Exit 0: written. Exit 2: usage / schema error, unreadable brief, or the receipt is tracked in the git index.
 */
import { spawnSync } from 'node:child_process'
import { mkdirSync, realpathSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  GATE_OVERRIDE_REASONS,
  GATE_OVERRIDE_REL,
  GATE_OVERRIDE_SCHEMA,
  parseGateOverrideForBrief,
  readBriefManifest,
} from './lib/gate-override.mts'

const USAGE =
  'Usage: node scripts/kovo-gate-override.mts --rule-id <id> ' +
  `--reason <${GATE_OVERRIDE_REASONS.join('|')}> --evidence "<proof>" [--repo <dir>]`
const TAG = '[kovo-gate-override]'

interface CliOpts {
  readonly ruleId: string
  readonly reason: string
  readonly evidence: string
  readonly repo: string
}

function parseArgs(argv: readonly string[]): CliOpts | null {
  const got = new Map<string, string>()
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i]!
    const value = argv[i + 1]
    if (!['--rule-id', '--reason', '--evidence', '--repo'].includes(flag) || value === undefined)
      return null
    got.set(flag, value)
  }
  const ruleId = got.get('--rule-id')
  const reason = got.get('--reason')
  const evidence = got.get('--evidence')
  if (ruleId === undefined || reason === undefined || evidence === undefined) return null
  return { ruleId, reason, evidence, repo: resolve(got.get('--repo') ?? process.cwd()) }
}

function runCli(
  argv: readonly string[],
  env: Record<string, string | undefined> = process.env,
  now: () => Date = () => new Date(),
  out: (line: string) => void = l => process.stdout.write(`${l}\n`),
  err: (line: string) => void = l => process.stderr.write(`${l}\n`),
): number {
  const opts = parseArgs(argv)
  if (!opts) {
    err(USAGE)
    return 2
  }
  const receipt = {
    schema: GATE_OVERRIDE_SCHEMA,
    rule_id: opts.ruleId,
    reason: opts.reason,
    evidence: opts.evidence.trim(),
    created_at: now().toISOString(),
  }
  const text = `${JSON.stringify(receipt, null, 2)}\n`
  const parsed = parseGateOverrideForBrief(text, readBriefManifest(env.KOVO_WORKER_BRIEF || null))
  if (parsed.kind === 'invalid') {
    for (const e of parsed.errors) err(`${TAG} GATE_OVERRIDE_INVALID ${e}`)
    return 2
  }
  const tracked = spawnSync('git', ['ls-files', '--error-unmatch', '--', GATE_OVERRIDE_REL], {
    cwd: opts.repo,
    encoding: 'utf8',
  })
  if (tracked.status === 0) {
    err(
      `${TAG} GATE_OVERRIDE_COMMITTED ${GATE_OVERRIDE_REL} is tracked in the git index: git rm --cached it first`,
    )
    return 2
  }
  const path = join(opts.repo, GATE_OVERRIDE_REL)
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, text)
  renameSync(tmp, path)
  out(
    `${TAG} HANDOFF_OVERRIDE_RECORDED rule_id=${receipt.rule_id} reason=${receipt.reason} path=${GATE_OVERRIDE_REL} ` +
      '(never commit it: the job settles state=handoff_override and is never auto-merged)',
  )
  return 0
}

function invokedDirectly(): boolean {
  if (!process.argv[1]) return false
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
}

if (invokedDirectly()) process.exitCode = runCli(process.argv.slice(2))
