/**
 * The background re-check of queued `unverified` tickets on a main that fails the whole-tree check ALONE (no
 * `main-red.lock`): a break the branch did not cause is no verdict on the branch, so the ticket must stay queued and
 * `unverified`, never settle `failed` under a status the orphan repair sweep spends the ticket's one repair on.
 * The job-done twin (`recheckDeferredBranch`) already gates on main health first.
 *
 * Drives the real `merge-train-queued-recheck.mts --only unverified` CLI (the standing consumer's `onQueue` pass) with
 * the real pre-enqueue check on this host (pool off), over a throwaway git repo whose committed stub compiler reports
 * one type error per `src/*.ts` file containing `BROKEN`. Controls: on a green main a clean branch is verified and a
 * branch carrying its own type error is still refused; a FAIL re-arms once main moves to a fixed commit.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test, type TestContext } from 'node:test'
import { TSC_BIN } from '../scripts/lib/incremental-tsc.mts'
import { ORPHAN_REPAIR_STATUSES } from '../scripts/lib/merge-train-orphan-sweep.mts'
import { preEnqueueStanding } from '../scripts/lib/pre-enqueue-deferral.mts'

const q = await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)
const script = (rel: string) => fileURLToPath(new URL(`../scripts/lib/${rel}`, import.meta.url))
const RECHECK_CLI = script('merge-train-queued-recheck.mts')
const PROBE_CLI = script('kovo-dispatch-main-alone-probe.mts')
const BRANCH = 'agents/feature'
const OK = 'export const ok = 1\n'
const BROKEN = 'export const n: number = "BROKEN"\n'

/** `tsc` stand-in: the gate's `--diagnostics` report, and one TS2322 per `src/*.ts` file containing BROKEN. */
const STUB_TSC = `
const { readdirSync, readFileSync } = require('node:fs')
const bad = readdirSync('src').filter(f => readFileSync('src/' + f, 'utf8').includes('BROKEN'))
for (const f of bad) console.log('src/' + f + "(1,14): error TS2322: Type 'string' is not assignable to type 'number'.")
console.log('Files: 1\\nLines: 1000\\nMemory used: 1000K\\nTotal time: 1s')
process.exitCode = bad.length ? 2 : 0
`

type Entry = {
  branch: string
  state: string
  status?: string
  preEnqueue?: { kind: string; diagnostic?: string }
}

/** A train repo whose main holds `src/shared.ts` = `mainBody`; the queued branch only adds `src/feature.ts`. */
function train(t: TestContext, mainBody: string, branchBody: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-unverified-red-main-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_|NODE_TEST_CONTEXT)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_POOL_OFF: '1',
    KOVO_ALLOW_LOCAL_HEAVY: '1',
    KOVO_NO_TSC_CACHE: '1',
    KOVO_PROOF_GT_CASSETTES_DIR: join(root, 'no-cassettes'), // never this host's bundle
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (rel: string, text: string) => {
    write(rel, text)
    git('add', '-A', '-f')
    git('commit', '-qm', rel)
    return git('rev-parse', 'HEAD')
  }
  write('tsconfig.json', '{}\n')
  write(TSC_BIN, STUB_TSC)
  write('node_modules/typescript/package.json', JSON.stringify({ version: '5.0.0' }))
  // The recall ratchet's base graders (pre-enqueue-recall-ratchet.mts): passing stubs.
  write('scripts/eval-tier2-judged-replay.mts', 'process.exit(0)\n')
  write('scripts/flash-gauntlet.mts', 'process.exit(0)\n')
  git('init', '-q', '-b', 'main')
  commit('src/shared.ts', OK)
  git('checkout', '-qb', BRANCH)
  const head = commit('src/feature.ts', branchBody)
  git('checkout', '-q', 'main')
  commit('src/other.ts', mainBody) // a direct push the branch never saw
  // This host's train record names the repo, so the verdict ledger resolves the train main as in production.
  writeFileSync(join(state, 'merge-train-host.json'), JSON.stringify({ host: hostname(), repo }))
  const file = join(state, 'merge-train-queue.json')
  q.enqueueBranch({ branch: BRANCH, sha: head, nonKernel: true }, { file, env })
  q.withQueue(file, (d: { entries: Entry[] }) => {
    const diagnostic = 'setup pre-enqueue unplaced: local_disabled'
    d.entries[0]!.preEnqueue = { kind: 'unverified', diagnostic }
  })
  const run = (args: string[]) => {
    const r = spawnSync(process.execPath, args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return r.stdout
  }
  return {
    state,
    head,
    fixMain: () => commit('src/other.ts', OK),
    entry: () => (q.readQueue(file).entries as Entry[]).find(e => e.branch === BRANCH)!,
    recheck: () =>
      run([
        RECHECK_CLI,
        '--repo',
        repo,
        '--base',
        'refs/heads/main',
        '--queue',
        file,
        '--only',
        'unverified',
      ]),
    /** The main-health probe every dispatcher red-main path consults. */
    mainAlone: () => {
      const arg = JSON.stringify({ repoRoot: repo, warmBuildInfo: null })
      const out = run([PROBE_CLI, '--main-alone-probe-child', arg])
      return JSON.parse(out) as { kind: string; why?: string }
    },
  }
}

test('a clean branch re-checked on a main that fails alone stays queued and unverified', t => {
  const fx = train(t, BROKEN, OK)
  const main = fx.mainAlone()
  assert.equal(main.kind, 'red', `precondition: main fails without the branch (${main.why})`)
  assert.match(main.why ?? '', /^tsc: src\/other\.ts/)
  const out = fx.recheck()
  assert.match(out, /^PRE_ENQUEUE_RECHECK start branch=agents\/feature /m)
  const e = fx.entry()
  assert.equal(
    e.state,
    'queued',
    `main's own type error settled the clean ticket state=${e.state} status=${e.status} ` +
      `orphan_repairable=${ORPHAN_REPAIR_STATUSES.includes(String(e.status))}\n${out}`,
  )
  assert.equal(e.preEnqueue?.kind, 'unverified')
})

test('control: on a green main the same clean branch is verified', t => {
  const fx = train(t, OK, OK)
  const main = fx.mainAlone()
  assert.equal(main.kind, 'green', String(main.why))
  const out = fx.recheck()
  assert.equal(fx.entry().state, 'queued', out)
  assert.equal(fx.entry().preEnqueue?.kind, 'verified', out)
})

test("control: on a green main a branch's own type error is still refused", t => {
  const fx = train(t, OK, BROKEN)
  const out = fx.recheck()
  assert.match(out, /^PRE_ENQUEUE_RECHECK refused .*ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL .*reason=tsc/m)
  assert.equal(fx.entry().state, 'failed')
})

test('control: a head failed on a red main is admitted again once main moves to a fixed commit', t => {
  const fx = train(t, BROKEN, OK)
  fx.recheck()
  fx.fixMain()
  assert.equal(preEnqueueStanding(fx.state, BRANCH, fx.head).kind, 'admitted')
})
