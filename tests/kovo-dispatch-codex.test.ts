/**
 * Optional Codex CLI sub-agent backend (scripts/lib/dispatch-codex.mjs) for kovo-dispatch + dispatch-worker:
 * model resolution, a fake codex binary end-to-end (fail-closed turn.failed, host commit), dry-run plans, and
 * local-only codex placement. Hermetic: temp dirs, $0.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const codex = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'dispatch-codex.mjs')).href
)) as Record<string, any>
const kd = (await import(pathToFileURL(KOVO_DISPATCH).href)) as Record<string, any>
const POOL_SCHEDULER = join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')
const ps = (await import(pathToFileURL(POOL_SCHEDULER).href)) as Record<string, any>
const rb = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'run-batch.mjs')).href
)) as Record<string, any>
const leases = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-leases.mjs')).href
)) as Record<string, any>

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dispatch-codex-')))
  tmpRoots.push(d)
  return d
}
// Hermetic state for the whole file (and every child inheriting process.env): never ~/.config/kovo/pool-events.jsonl.
process.env.KOVO_STATE_DIR = join(tmp(), 'state')
// runCodexWorker launches codex as `nice -n 10 <codex>` (real niceness: codex-nice-and-fast-test-os-timeout.test.ts).
// Here every codex is a node stub: at nice 10 it gets ~1/9 of a nice-0 CPU share, so under gate load its ~0.2s startup
// stretched past the 25s case budget (isolated retries passed). A pass-through `nice` first on PATH (inherited by
// every child, incl. the real-process ladder) keeps the `nice -n 10 <codex>` spawn path at the test's own priority.
const NICE_SHIM_DIR = join(tmp(), 'nice-shim')
mkdirSync(NICE_SHIM_DIR)
writeFileSync(
  join(NICE_SHIM_DIR, 'nice'),
  '#!/bin/sh\n[ "$1" = -n ] || exit 125\nshift 2\nexec "$@"\n',
)
chmodSync(join(NICE_SHIM_DIR, 'nice'), 0o755)
process.env.PATH = `${NICE_SHIM_DIR}${delimiter}${process.env.PATH ?? ''}`
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function makeRepo() {
  const root = tmp()
  const repo = join(root, 'repo')
  makeFixtureRepo('empty-main', { repo })
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  writeFileSync(join(repo, 'README.md'), 'x\n')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Summarize the pool node uptime table. MARKER-7c1\n')
  return { root, repo, brief: join(root, 'brief.md') }
}

/**
 * Fake codex: reads the stdin prompt, echoes whether MARKER-7c1 arrived on stdin (never argv), records argv,
 * and with `--yolo` creates a file in its `-C` dir (exercises the host commit).
 */
function fakeCodex(dir: string, { fail = false } = {}) {
  const bin = join(dir, 'fake-codex.cjs')
  const events = fail
    ? `[{type:'thread.started',thread_id:'t'},{type:'turn.failed',error:{message:'boom'}}]`
    : `[{type:'thread.started',thread_id:'t'},{type:'item.completed',item:{type:'agent_message',text}},` +
      `{type:'turn.completed',usage:{input_tokens:5,output_tokens:2}}]`
  writeFileSync(
    bin,
    `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path')
const argv = process.argv.slice(2)
let stdin = ''
process.stdin.on('data', c => (stdin += c)).on('end', () => {
  const cwd = argv[argv.indexOf('-C') + 1]
  fs.writeFileSync(path.join(${JSON.stringify(dir)}, 'argv.json'), JSON.stringify(argv))
  if (argv.includes('--yolo')) fs.writeFileSync(path.join(cwd, 'codex-edit.txt'), 'edit\\n')
  const text = 'stdin-marker=' + stdin.includes('MARKER-7c1') + ' argv-marker=' + argv.join(' ').includes('MARKER-7c1')
  for (const e of ${events}) process.stdout.write(JSON.stringify(e) + '\\n')
})
`,
  )
  chmodSync(bin, 0o755)
  return bin
}

/**
 * The dispatcher in-process (its exported `main`, no node boot) for plan / usage / fail-fast cases that never reach a
 * job child, with the env a real child of this test process would get.
 */
function dispatchCli(args: string[], cwd: string, env: Record<string, string> = {}) {
  return runKovoDispatchCli(args, {
    cwd,
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '', ...env },
  })
}

// Every case owns its temp dirs / repos / state dir, so the describes (and the real-process cases) overlap.
describe('kovo-dispatch codex backend', { concurrency: true }, () => {
  describe('codex model resolution', () => {
    it('kovo-dispatch resolveModel + normalizeJob accept codex models and reject serviceTier on Claude models', () => {
      assert.deepEqual(kd.resolveModel('astra'), {
        alias: 'astra',
        expectedModel: 'gpt-6.3-astra',
        backend: 'codex',
        serviceTier: null,
      })
      const job = kd.normalizeJob({
        stream: 's',
        promptFile: 'p.md',
        model: 'sol-61',
        mode: 'research',
        serviceTier: 'flex',
      })
      assert.equal(job.serviceTier, 'flex')
      assert.throws(
        () =>
          kd.normalizeJob({
            stream: 's',
            promptFile: 'p.md',
            model: 'opus',
            serviceTier: 'priority',
          }),
        /serviceTier only applies to codex models/,
      )
      assert.throws(
        () =>
          kd.normalizeJob({
            stream: 's',
            promptFile: 'p.md',
            model: 'sol-61',
            serviceTier: 'ultrafast',
          }),
        /ultrafast was removed/,
      )
    })
  })

  describe('runCodexWorker (fake codex binary)', { concurrency: true }, () => {
    it('a turn.failed stream exits non-zero (fail closed, no text)', async () => {
      const dir = tmp()
      const env = {
        ...process.env,
        KOVO_DISPATCH_CODEX_BIN: fakeCodex(dir, { fail: true }),
        KOVO_DISPATCH_LOG_DIR: dir,
      }
      const res = await codex.runCodexWorker({
        mode: 'research',
        model: 'astra',
        worktree: dir,
        prompt: 'x',
        env,
      })
      assert.equal(res.exitCode, 1)
      assert.equal(res.reason, 'codex-turn-failed')
      assert.equal(res.error, 'boom')
    })

    it('implement: the host commits the worktree diff after a clean exit', async () => {
      const { root, repo } = makeRepo()
      const env = {
        ...process.env,
        KOVO_DISPATCH_CODEX_BIN: fakeCodex(root),
        KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
      }
      const head = git(repo, 'rev-parse', 'HEAD')
      const res = await codex.runCodexWorker({
        mode: 'implement',
        model: 'sol',
        worktree: repo,
        prompt: 'x',
        env,
        stream: 's1',
      })
      assert.equal(res.exitCode, 0)
      assert.equal(res.committed, true)
      assert.equal(git(repo, 'rev-parse', 'HEAD~1'), head)
      assert.equal(git(repo, 'log', '-1', '--format=%s'), 'chore(s1): codex gpt-6.2-sol implement')
      assert.equal(git(repo, 'status', '--porcelain'), '')
    })
  })

  describe('CLI dry-runs', { concurrency: true }, () => {
    const planOf = (stdout: string) => JSON.parse(stdout).jobs as Record<string, any>[]

    it('kovo-dispatch --model sol|sol-fast|sol-6|sol-61|astra --dry-run: codex, exact model, standard tier, local', async () => {
      const { repo, brief } = makeRepo()
      const models = [
        ['sol', 'gpt-6.2-sol'],
        ['sol-fast', 'gpt-6.2-sol'],
        ['sol-6', 'gpt-6-sol'],
        ['sol-61', 'gpt-6.1-sol'],
        ['astra', 'gpt-6.3-astra'],
      ] as const
      const runs = await Promise.all(
        models.map(([model]) => {
          const args = [
            '--stream',
            `q-${model}`,
            '--prompt-file',
            brief,
            '--model',
            model,
            '--mode',
            'research',
          ]
          return dispatchCli([...args, '--out', 'o.md', '--dry-run'], repo)
        }),
      )
      for (const [i, [, id]] of models.entries()) {
        const r = runs[i]!
        assert.equal(r.code, 0, r.stderr)
        const [j] = planOf(r.stdout)
        assert.equal(j.backend, 'codex')
        assert.equal(j.expectedModel, id)
        assert.equal(j.serviceTier, null, 'standard (non-fast) tier by default')
        assert.equal(
          j.codexArgv.some((a: string) => a.startsWith('service_tier=')),
          false,
        )
        assert.equal(j.codexArgv[j.codexArgv.indexOf('-s') + 1], 'read-only')
        assert.equal(j.worker.sandbox, 'read-only')
        assert.deepEqual(j.placement.candidates, ['local'])
        assert.equal(j.placement.pinnedLocal, codex.CODEX_LOCAL_ONLY_REASON)
        assert.equal(j.remote, null)
        assert.doesNotMatch(JSON.stringify(j.codexArgv), /MARKER-7c1/)
      }
    })
  })

  // CODEX-LOCAL-ONLY: only the `local` node can advertise the `codex` capability (remote probes never do).
  /** Remote probe line: `l1 l5 nproc memTotalKb memAvailKb claude docker kvm heavy dk dc dr ds psiCpu psiMem codex`. */
  const probeLine = (load1: number, codexCap: 0 | 1) =>
    `${load1} ${load1} 16 67108864 60000000 1 1 0 0 104857600 0 0 0 0 0 ${codexCap}`

  describe('codex local-only placement (CODEX-LOCAL-ONLY)', () => {
    it('selectNode + the run-batch ledger seam: remote nodes never advertise codex, only local can take it', () => {
      const remote = [
        { name: 'kw-a', ...ps.parseRemoteProbe(probeLine(0, 0)) },
        { name: 'kw-b', ...ps.parseRemoteProbe(probeLine(4, 1)) },
      ].map(n => ({ ...n, online: true, interactive: false }))
      assert.deepEqual(
        remote.map(n => n.hasCodex === true),
        [false, false],
        'a remote probe reporting codex=1 is ignored (CODEX-LOCAL-ONLY)',
      )
      const local = { ...remote[1], name: 'local', local: true, hasCodex: true }
      const nodes = [remote[0], local]
      assert.equal(
        ps.selectNode(nodes, 'coding-worker').node,
        'kw-a',
        'headless idler wins without a cap',
      )
      const d = ps.selectNode(nodes, 'coding-worker', {}, { requiredCap: 'codex' })
      assert.equal(d.node, 'local')
      assert.deepEqual(d.rejected, [{ node: 'kw-a', reason: 'requires_codex' }])
      const none = ps.selectNode(remote, 'coding-worker', {}, { requiredCap: 'codex' })
      assert.equal(none.action, 'wait')
      assert.equal(none.reason, 'no_eligible_node')
      assert.throws(
        () => ps.selectNode(nodes, 'coding-worker', {}, { requiredCap: 'gpu' }),
        /unknown node capability/,
      )
      // run-batch's lease transaction forwards the job's requiredCap (kovo-dispatch runBatchJob field).
      const ledger = rb.createInflightLedger({ store: leases.createMemoryLeaseStore() })
      const job = { name: 'rp-x', kind: 'coding-worker', requiredCap: 'codex' }
      assert.equal(ledger.place(job, { nodes }).decision.node, 'local')
      ledger.remove(job)
      const claudeJob = { name: 'rp-y', kind: 'coding-worker' }
      assert.equal(ledger.place(claudeJob, { nodes }).decision.node, 'kw-a')
      ledger.remove(claudeJob)
    })
  })
})
