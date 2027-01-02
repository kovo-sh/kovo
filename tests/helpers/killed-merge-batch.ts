/**
 * Merge batches that can be killed while they run. A process of its own runs the real `runMergeBatch` over a repo with an
 * origin; A and B are red together, A passes alone and is pushed, and B's gate is held open. Real git, ledger, review start
 * and release check; scripted are the gate's answers and the reviewer (no test starts a review).
 */
import './private-sources.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  appendLedger,
  ledgerPath,
  readLedger,
  reviewIdFor,
} from '../../scripts/lib/post-merge-review-ledger.mts'
import { GIT_ENV } from './force-land-fixture.ts'
import { startForTest } from './spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '../..')
const url = (path: string) => JSON.stringify(pathToFileURL(join(ROOT, path)).href)
const SHARED = 'tests/shared.test.ts'

/**
 * One merge batch in a process of its own. The gate asks its parent: it prints the branches it gates and waits for the
 * line that answers them.
 */
const BATCH = `
import { createInterface } from 'node:readline'
import { writeFileSync } from 'node:fs'
const { runMergeBatch } = await import(${url('scripts/merge-batch.mjs')})
const { reviewStart } = await import(${url('tests/helpers/force-land-in-process.ts')})
const { repo, stateDir, branches } = JSON.parse(process.env.PROOF_BATCH)
const waiting = new Map()
const lines = createInterface({ input: process.stdin })
lines.on('line', line => {
  const { gated, pass } = JSON.parse(line)
  waiting.get(gated)(pass)
})
const gate = async ({ branches }) => {
  const gated = [...branches].sort().join('+')
  const answer = new Promise(done => waiting.set(gated, done))
  process.stdout.write(JSON.stringify({ gated }) + '\\n')
  if (await answer) return { ok: true }
  const logPath = stateDir + '/gate-' + gated + '.log'
  writeFileSync(logPath, 'FAIL ${SHARED}\\n  AssertionError: expected 1 got 2\\n')
  return { ok: false, logPath }
}
const clean = { kind: 'conclusive' }
await runMergeBatch(
  { repo, branches, base: 'main', remoteGate: 'off', stateDir, push: true },
  {
    gate,
    kernelReview: () => ({ ok: true }),
    landingChecks: async () => ({ ok: true, reason: '' }),
    skipSync: true,
    postMergeReview: reviewStart().start,
    smartTriageModel: async () => ({ ok: false, reason: 'the model answers nothing' }),
    rerunOnBase: async () => ({ ...clean, value: {} }),
    rerunChecksOnBase: async () => ({ ...clean, value: { failing: new Map() } }),
  },
)
lines.close()
`

/** The repository, its origin and ledger, and what the batches, the reviewer and a release cut do there. */
export function world(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-landing-no-review-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, origin, stateDir] = ['repo', 'origin.git', 'state'].map(d => join(root, d))
  for (const d of [repo!, stateDir!]) mkdirSync(d, { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, text: string) => {
    mkdirSync(dirname(join(repo!, file)), { recursive: true })
    writeFileSync(join(repo!, file), text)
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  git('init', '-q', '--bare', '-b', 'main', origin!)
  git('init', '-q', '-b', 'main')
  commit('README.md', 'app\n')
  const first = git('rev-parse', 'main')
  commit(SHARED, 'export {}\n')
  git('remote', 'add', 'origin', origin!)
  git('push', '-q', 'origin', 'main')
  for (const name of ['a', 'b']) {
    git('checkout', '-q', '-b', name, 'main')
    commit(`src/${name}.ts`, `export const ${name} = 1\n`)
  }
  git('checkout', '-q', 'main')
  const shas = { a: git('rev-parse', 'a'), b: git('rev-parse', 'b') }
  // Nothing leaves this computer: the pool is this machine, and a program that would reach out only leaves its name.
  const [bin, reached, pool] = ['bin', 'reached', 'pool.json'].map(f => join(root, f))
  mkdirSync(bin!)
  for (const program of ['ssh', 'claude', 'codex', 'gemini', 'agy', 'rsync'])
    writeFileSync(join(bin!, program), `#!/bin/sh\necho ${program} >> '${reached}'\nexit 1\n`, {
      mode: 0o755,
    })
  writeFileSync(pool!, JSON.stringify({ nodes: [{ name: 'local', local: true }] }))
  const env = {
    ...{ ...GIT_ENV, PATH: `${bin}:${process.env.PATH}`, KOVO_SSH_BIN: join(bin!, 'ssh') },
    ...{ KOVO_POOL_CONFIG: pool, KOVO_POOL_LEASES_PATH: join(root, 'leases.json') },
    ...{ KOVO_GATE_STATE_DIR: stateDir, KOVO_STATE_DIR: stateDir, KOVO_TMPDIR: join(root, 'tmp') },
    ...{ NODE_TEST_CONTEXT: 'child-v8', KOVO_NO_OPUS_REVIEW: undefined },
  }
  const stayedHere = () => assert.equal(existsSync(reached!), false, 'nothing left this computer')
  const ledger = ledgerPath(stateDir!)
  /** The ledger's rows of a review of `base..head` that found nothing. */
  const reviewed = (base: string, head: string, landed: string[]) => {
    const range = { reviewId: reviewIdFor(base, head), base, head, landed }
    const ts = new Date().toISOString()
    appendLedger(ledger, [
      { kind: 'review_done', ...range, ts, verdict: 'PASS', findings: 0, openP0: 0 },
    ])
  }
  reviewed(first, git('rev-parse', 'main'), ['agents/before']) // main is reviewed up to where the batches start
  writeFileSync(join(stateDir!, 'coord-backlog.jsonl'), '') // the coordinator names no P0

  /** Starts a batch. `gates()`: the next gate it asks about; `answer`: what that gate says. */
  const batch = (...branches: string[]) => {
    const PROOF_BATCH = JSON.stringify({ repo, stateDir, branches })
    const args = ['--input-type=module', '-e', BATCH]
    const options = { cwd: repo!, env: { ...env, PROOF_BATCH }, stdin: 'pipe' } as const
    const { child } = startForTest(t, process.execPath, args, options)
    const { stdin, stdout, stderr } = child
    assert.ok(stdin && stdout && stderr)
    let err = ''
    stderr.on('data', chunk => (err += String(chunk)))
    const closed = once(child, 'close')
    const asked = createInterface({ input: stdout })[Symbol.asyncIterator]()
    return {
      closed,
      err: () => err,
      kill: () => child.kill('SIGKILL'),
      answer: (gated: string, pass: boolean) => stdin.write(`${JSON.stringify({ gated, pass })}\n`),
      gates: async () => {
        const next = await asked.next()
        assert.ok(!next.done, `the batch ended early: ${err}`)
        return (JSON.parse(next.value) as { gated: string }).gated
      },
      /** Until the batch said `text`. */
      said: async (text: RegExp) => {
        while (!text.test(err))
          await Promise.race([
            once(stderr, 'data'),
            closed.then(() => assert.ok(text.test(err), err)),
          ])
      },
    }
  }
  const onOrigin = (sha: string) =>
    spawnSync('git', ['merge-base', '--is-ancestor', sha, 'main'], { cwd: origin, env: GIT_ENV })
      .status === 0
  /** The ranges of the ledger's review rows that hold `sha`. */
  const reviewsOf = (sha: string) =>
    readLedger(ledger).records.filter(
      r =>
        'base' in r &&
        'head' in r &&
        git('rev-list', `${r.base}..${r.head}`).split('\n').includes(sha),
    ).length
  /** The reviewer answers every started review: nothing found. */
  const reviewsEnd = () => {
    for (const r of readLedger(ledger).records)
      if (r.kind === 'review_started') reviewed(r.base, r.head, r.landed)
  }
  /** What a release cut of origin's main runs. */
  const releaseCheck = () => {
    const script = join(ROOT, 'scripts', 'check-post-merge-review.mts')
    const commit = git('rev-parse', 'origin/main')
    const args = ['--fail-on-open', '--commit', commit, '--root', repo!, '--state-dir', stateDir!]
    const r = spawnSync(process.execPath, [script, ...args], { cwd: repo, encoding: 'utf8', env })
    return { passes: r.status === 0, out: r.stdout + r.stderr }
  }
  return { shas, batch, onOrigin, reviewsOf, reviewsEnd, releaseCheck, stayedHere }
}

/** A and B are red together, so each is gated alone: A passes and is pushed, then B's gate is open. */
export async function landsOnlyA(pc: ReturnType<typeof world>) {
  const batch = pc.batch('a', 'b')
  assert.equal(await batch.gates(), 'a+b')
  batch.answer('a+b', false)
  assert.equal(await batch.gates(), 'a')
  batch.answer('a', true)
  assert.equal(await batch.gates(), 'b')
  await batch.said(/^LANDING_TIMING .*branches=a\b/m)
  assert.deepEqual([pc.onOrigin(pc.shas.a), pc.onOrigin(pc.shas.b)], [true, false], batch.err())
  return batch
}
