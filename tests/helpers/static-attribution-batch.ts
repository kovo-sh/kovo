/**
 * Shared kit of the static attribution suites (tests/merge-batch-static-attribution.test.ts,
 * tests/merge-batch-static-attribution-kept.test.ts): the real runMergeBatch over a temp git repo with an injected gate
 * and check runner. The branch history is built once per test process and copied per case.
 */
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  BATCH_DECISION_LEDGER_FILE,
  type BatchDecisionRow,
} from '../../scripts/lib/merge-batch-decision-ledger.mts'
import type { RerunOnBase } from '../../scripts/lib/merge-batch-main-red.mts'
import type { RerunChecksAtCommits } from '../../scripts/lib/merge-batch-main-red-checks.mts'
import type { TriageModel } from '../../scripts/lib/merge-batch-smart-triage.mts'
import { conclusive, inconclusive } from '../../scripts/lib/merge-infra-verdict.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
export const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'static',
  GIT_AUTHOR_EMAIL: 'static@test.local',
  GIT_COMMITTER_NAME: 'static',
  GIT_COMMITTER_EMAIL: 'static@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
export const TYPECHECK = 'typecheck'
export const PIN = 'static: repo pins'
export const NAMES = ['b1', 'b2', 'b3', 'b4', 'b5', 'b6', 'b7', 'b8']

/** Git over `repo`, and a commit of `files` on its current branch. */
function repoOps(repo: string) {
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  return { git, commit }
}

/** Empty repo and state dirs, removed with the test. */
function tempDirs(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-static-attr-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-static-attr-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  return { repo, stateDir }
}

export function tempRepo(t: TestContext) {
  const dirs = tempDirs(t)
  const ops = repoOps(dirs.repo)
  ops.git('init', '-q', '-b', 'main')
  return { ...dirs, ...ops }
}

let template: string | null = null
/** main plus one branch per entry of `NAMES`, each adding `<name>.ts`. */
function branchesTemplate(): string {
  if (template !== null) return template
  const repo = mkdtempSync(join(tmpdir(), 'kovo-static-attr-template-'))
  process.once('exit', () => rmSync(repo, { recursive: true, force: true }))
  const { git, commit } = repoOps(repo)
  git('init', '-q', '-b', 'main')
  commit({ 'lib.ts': 'export const v = 1\n' }, 'base')
  for (const name of NAMES) {
    git('checkout', '-q', '-b', name, 'main')
    commit({ [`${name}.ts`]: `export const ${name} = 1\n` }, name)
  }
  git('checkout', '-q', 'main')
  template = repo
  return repo
}

/** A case's own copy of the template; `members` reads which of `names` a commit holds. */
export function setup(t: TestContext, names: readonly string[]) {
  const dirs = tempDirs(t)
  cpSync(branchesTemplate(), dirs.repo, { recursive: true })
  const ops = repoOps(dirs.repo)
  ops.git('update-index', '-q', '--refresh') // the index caches inodes and ctimes, which the copy changed
  const held = new Map<string, readonly string[]>()
  const members = (sha: string) => {
    const known = held.get(sha)
    if (known) return known
    const files = new Set(ops.git('ls-tree', '--name-only', sha).split('\n'))
    const read = names.filter(n => files.has(`${n}.ts`))
    held.set(sha, read)
    return read
  }
  return { ...dirs, ...ops, members }
}
type Env = ReturnType<typeof setup>

const phaseLog = (phase: string, body: string) =>
  [`== ${phase.replace(/^static: /, '')}`, body, '', '== phase summary'].join('\n') +
  `\nworker-gate: FAILED_PHASES=${phase}\n`
export const tscLog = (name: string) =>
  phaseLog(TYPECHECK, `${name}.ts(1,14): error TS2322: Type 'number' is not assignable.`)
export const pinLog = phaseLog(PIN, '[pins] stale pin: <file>:<name> is no longer a WeakMap')

/** In place of a gate's log: the gate lost its machine, so it has no verdict. */
export const LOST = 'no machine'
/** The gate's log for the gated members (or `LOST`), or null when they pass. */
export type Verdict = (members: readonly string[]) => string | null

export async function run(
  env: Env,
  names: readonly string[],
  verdict: Verdict,
  checks: ChecksFake,
  drumLeads: readonly string[] = [],
  priorities: Readonly<Record<string, string>> = {},
  ports: { readonly smartTriageModel?: TriageModel; readonly rerunOnBase?: RerunOnBase } = {},
) {
  const gated: string[][] = []
  /** The members of each tip the batch said will never land, and how many gates had run then. */
  const refused: { members: readonly string[]; gates: number }[] = []
  const asked: Array<{ commits: (readonly string[])[]; phases: readonly string[] }> = []
  const gate = async ({ tipSha, branches }: { tipSha: string; branches: string[] }) => {
    gated.push([...branches].sort()) // the tip also holds whatever landed before
    const log = verdict(env.members(tipSha))
    if (log === null) return { ok: true }
    if (log === LOST) return { ok: false, unavailable: true, fault: LOST }
    const logPath = join(env.stateDir, `gate-${gated.length}.log`)
    writeFileSync(logPath, log)
    return { ok: false, logPath }
  }
  const rerunChecksAtCommits: RerunChecksAtCommits = async req => {
    asked.push({ commits: req.commits.map(env.members), phases: req.phases })
    if (checks.kind === 'inconclusive') return inconclusive('remote', 'no node')
    const failingAt = (sha: string) =>
      new Map(req.phases.map(p => [p, checks.red(p, env.members(sha))] as const))
    return conclusive(new Map(req.commits.map(c => [c, { failing: failingAt(c) }] as const)))
  }
  const err: string[] = []
  const realWrite = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    err.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches: names,
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        opusReview: false,
        drumLeads,
        priorities,
      },
      {
        gate,
        rerunChecksAtCommits,
        kernelReview: () => ({ ok: true }),
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
        tipRefused: (tip: string) =>
          void refused.push({ members: env.members(tip), gates: gated.length }),
        rerunOnBase: async () => conclusive({}),
        rerunChecksOnBase: async () => conclusive({ failing: new Map() }),
        flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
        ...ports,
      },
    )
    const file = join(env.stateDir, BATCH_DECISION_LEDGER_FILE)
    const ledger = readFileSync(file, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as BatchDecisionRow)
    const row = (b: string) => s.results.find((r: { branch: string }) => r.branch === b)
    const lines = err.join('').split('\n')
    const attributed = lines.filter(l => l.startsWith('STATIC_ATTRIBUTED '))
    return { merged: [...s.merged].sort(), row, gated, refused, asked, ledger, attributed, lines }
  } finally {
    process.stderr.write = realWrite
  }
}
export type ChecksFake =
  | { kind: 'inconclusive' }
  | { kind: 'runs'; red: (phase: string, members: readonly string[]) => boolean }

/** b1 breaks the typecheck (the log cites its line); with b1 gone, b2 breaks a check that cites none. */
export const recorded: Verdict = m =>
  m.includes('b1') ? tscLog('b1') : m.includes('b2') ? pinLog : null
export const b2Alone: ChecksFake = { kind: 'runs', red: (p, m) => p === PIN && m.includes('b2') }
export const without = (...out: string[]) => NAMES.filter(n => !out.includes(n))
