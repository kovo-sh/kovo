/**
 * kovo-dispatch `leaseWait`: a pure file-lease mutex beside the `dependsOn` code prerequisite
 * (scripts/lib/kovo-dispatch-dag.mjs, kovo-dispatch-dag-lease.mjs, kovo-dispatch-dag-inbox.mts).
 * Parse time: leaseWait orders overlapping leases (unordered overlaps still fail closed), unknown ids and cycles
 * through leaseWait fail. Run time: a leaseWait node starts once its upstream TERMINATED and runs even when that
 * upstream failed, while a dependsOn sibling is still skipped-upstream-failed. `--append` auto-chaining onto an
 * overlapping live lease emits leaseWait, so the active job's failure never cascade-skips the appended job.
 * Real process: the actual CLI runs a cmd DAG (`exit 1` upstream) and a `--dag --dry-run --json` edge table.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { openDagRun, readDagRunMeta } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
type Fn = (...a: any[]) => any
const lib = (rel: string) => new URL(`../scripts/${rel}`, import.meta.url).href
const { normalizeJob, runKovoDispatch } = (await import(lib('kovo-dispatch.mjs'))) as Record<
  string,
  Fn
>
const dag = (await import(lib('lib/kovo-dispatch-dag.mjs'))) as Record<string, Fn> & {
  DAG_SKIPPED: string
}
const { KovoDispatchUsageError } = (await import(lib('lib/kovo-dispatch-results.mjs'))) as {
  KovoDispatchUsageError: new (message: string) => Error
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
async function until(cond: () => boolean, what: string, ms = 4000) {
  const deadline = Date.now() + ms
  while (!cond()) {
    assert.ok(Date.now() < deadline, `timed out waiting for ${what}`)
    await sleep(15)
  }
}

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lease-wait-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const state = join(root, 'state')
  const env: Record<string, string> = {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_WORKTREES_DIR: join(root, 'worktrees'),
    HOME: root,
  }
  const brief = (name: string) => {
    const p = join(root, `${name}.md`)
    writeFileSync(p, 'Add a unit test for the parser seam and keep it deterministic.\n')
    return p
  }
  return { root, repo, env, brief }
}
type Fx = ReturnType<typeof fixture>

const parse = (fx: Fx, list: unknown[]) =>
  dag.parseDagManifest(list, {
    baseDir: fx.root,
    normalizeJob,
    UsageError: KovoDispatchUsageError,
  })
const job = (fx: Fx, id: string, extra: Record<string, unknown> = {}) => ({
  stream: id,
  promptFile: fx.brief(id),
  ...extra,
})

describe('leaseWait parse-time validation', () => {
  it('orders overlapping leases (an unordered plain overlap is a soft hint; exclusive chains)', () => {
    const fx = fixture()
    const a = job(fx, 'a', { lease: ['scripts/lib/x.mjs'] })
    const soft = parse(fx, [a, job(fx, 'b', { lease: ['scripts/lib/*.mjs'] })])
    assert.deepEqual(dag.dagWaves(soft), [['a', 'b']]) // both launch at once
    const excl = parse(fx, [a, job(fx, 'b', { lease: ['scripts/lib/*.mjs'], exclusive: true })])
    assert.deepEqual(excl[1].leaseWait, ['a'])
    const nodes = parse(fx, [a, job(fx, 'b', { lease: ['scripts/lib/*.mjs'], leaseWait: ['a'] })])
    assert.deepEqual(nodes[1].leaseWait, ['a'])
    assert.deepEqual(nodes[1].dependsOn, [])
    assert.equal(nodes[0].leaseWait, undefined)
    assert.deepEqual(dag.dagWaves(nodes), [['a'], ['b']])
    assert.match(
      dag.formatDagPlan(nodes),
      /b \[implement\/.*\] lease=scripts\/lib\/\*\.mjs.* <- a \(lease-wait\)/,
    )
  })

  it('a cycle through leaseWait, an unknown leaseWait id and an id in both lists fail closed', () => {
    const fx = fixture()
    assert.throws(
      () => parse(fx, [job(fx, 'a', { dependsOn: ['b'] }), job(fx, 'b', { leaseWait: ['a'] })]),
      /dependency cycle (a -> b -> a|b -> a -> b)/,
    )
    assert.throws(
      () => parse(fx, [job(fx, 'a', { leaseWait: ['ghost'] })]),
      /job a leaseWait unknown job "ghost"/,
    )
    assert.throws(
      () => parse(fx, [job(fx, 'a'), job(fx, 'b', { dependsOn: ['a'], leaseWait: ['a'] })]),
      /"a" is in both dependsOn and leaseWait/,
    )
    assert.throws(
      () => parse(fx, [job(fx, 'a', { leaseWait: 'b' })]),
      /leaseWait must be an array of job ids/,
    )
  })
})

describe('leaseWait at run time (runDag)', () => {
  it('a failed upstream releases its leaseWait job (runs after) but skips its dependsOn job', async () => {
    const order: string[] = []
    const lines: string[] = []
    const nodes = [
      { id: 'A', kind: 'cmd', dependsOn: [] },
      { id: 'B', kind: 'cmd', dependsOn: [], leaseWait: ['A'] },
      { id: 'C', kind: 'cmd', dependsOn: ['A'] },
    ]
    const runNode = async (n: { id: string }) => {
      order.push(`start:${n.id}`)
      await sleep(10)
      order.push(`end:${n.id}`)
      return { exit: n.id === 'A' ? 1 : 0 }
    }
    const results = await dag.runDag(nodes, { runNode, say: (l: string) => lines.push(l) })
    assert.deepEqual(order, ['start:A', 'end:A', 'start:B', 'end:B'])
    assert.equal(results.get('A').status, 'failed')
    assert.equal(results.get('B').status, 'ok')
    assert.equal(results.get('C').status, dag.DAG_SKIPPED)
    assert.ok(
      lines.some(l => /DAG_START id=B lease_wait=A:failed$/.test(l)),
      lines.join('\n'),
    )
    assert.ok(lines.some(l => /DAG_SKIP id=C reason=upstream-failed upstream=A/.test(l)))
  })

  it('a skipped upstream is terminal too: leaseWait on a skipped node still runs', async () => {
    const nodes = [
      { id: 'A', kind: 'cmd', dependsOn: [] },
      { id: 'S', kind: 'cmd', dependsOn: ['A'] },
      { id: 'W', kind: 'cmd', dependsOn: [], leaseWait: ['S'] },
    ]
    const runNode = async (n: { id: string }) => ({ exit: n.id === 'A' ? 1 : 0 })
    const results = await dag.runDag(nodes, { runNode })
    assert.equal(results.get('S').status, dag.DAG_SKIPPED)
    assert.equal(results.get('W').status, 'ok')
  })
})

describe('kovo-dispatch --dag leaseWait (real process)', () => {
  const run = (fx: Fx, args: string[]) =>
    spawnSync(process.execPath, [SCRIPT, ...args], {
      cwd: fx.repo,
      env: { ...process.env, ...fx.env, KOVO_POOL_OFF: '1', CI: '' },
      encoding: 'utf8',
      timeout: 20_000,
    })

  it('runs the leaseWait job after a failed upstream; the dependsOn job is skipped', () => {
    const fx = fixture()
    const dagFile = join(fx.root, 'dag.json')
    writeFileSync(
      dagFile,
      JSON.stringify([
        { id: 'A', cmd: 'exit 1' },
        { id: 'B', cmd: 'touch b-ran', leaseWait: ['A'] },
        { id: 'C', cmd: 'touch c-ran', dependsOn: ['A'] },
      ]),
    )
    const r = run(fx, ['--dag', dagFile, '--append-window-sec', '0'])
    const out = `${r.stdout}\n${r.stderr}`
    assert.notEqual(r.status, 0, out)
    assert.ok(existsSync(join(fx.repo, 'b-ran')), out)
    assert.ok(!existsSync(join(fx.repo, 'c-ran')), out)
    assert.match(out, /DAG_START id=B lease_wait=A:failed/)
    assert.match(out, /^B \| cmd \| ok \| 0 /m)
    assert.match(out, /^C \| cmd \| skipped-upstream-failed \| - /m)
  })

  it('--dry-run --json prints the dependsOn / leaseWait edge table', () => {
    const fx = fixture()
    const dagFile = join(fx.root, 'dag.json')
    writeFileSync(
      dagFile,
      JSON.stringify([
        { id: 'A', cmd: 'true' },
        { id: 'B', cmd: 'true', leaseWait: ['A'] },
        { id: 'C', cmd: 'true', dependsOn: ['A'] },
      ]),
    )
    const r = run(fx, ['--dag', dagFile, '--pool', 'local', '--dry-run', '--json'])
    assert.equal(r.status, 0, r.stderr)
    const plan = JSON.parse(r.stdout.slice(r.stdout.indexOf('{')))
    assert.deepEqual(plan.dag, [
      { id: 'A', kind: 'cmd', dependsOn: [], leaseWait: [] },
      { id: 'B', kind: 'cmd', dependsOn: [], leaseWait: ['A'] },
      { id: 'C', kind: 'cmd', dependsOn: ['A'], leaseWait: [] },
    ])
  })
})

describe('--append auto-chaining emits leaseWait', () => {
  it('chains an append overlapping an exclusive node by leaseWait; the active job failing never skips it', async () => {
    const fx = fixture()
    const mainRepo = dirname(
      execFileSync(
        'git',
        ['-C', fx.repo, 'rev-parse', '--path-format=absolute', '--git-common-dir'],
        {
          encoding: 'utf8',
        },
      ).trim(),
    )
    const lines: string[] = []
    const live = openDagRun({
      env: fx.env,
      repo: mainRepo,
      baseRef: 'HEAD',
      waveTitle: 'wave',
      appendWindowSec: 1800,
      normalizeJob,
      UsageError: KovoDispatchUsageError,
      say: l => lines.push(l),
      pollMs: 20,
    })
    let releaseBase: (v: { exit: number }) => void = () => {}
    const ran: string[] = []
    const runNode = async (n: { id: string }) => {
      ran.push(n.id)
      if (n.id === 'base') return new Promise<{ exit: number }>(r => (releaseBase = r))
      return { exit: 0 }
    }
    const base = {
      id: 'base',
      kind: 'job',
      dependsOn: [],
      job: normalizeJob({ stream: 'base', promptFile: fx.brief('base') }, { baseDir: fx.root }),
      lease: ['scripts/lib/a.mjs'],
      exclusive: true, // only an exclusive live node auto-chains an overlapping append
    }
    const done = dag.runDag([base], { runNode, say: (l: string) => lines.push(l), live })
    await until(() => ran.includes('base'), 'base start')
    const args = ['--append', live.runId, '--stream', 'next', '--prompt-file', fx.brief('next')]
    const stdout = { text: '', write: (s: string) => ((stdout.text += s), true) }
    const stderr = { text: '', write: (s: string) => ((stderr.text += s), true) }
    const dry = [...args, '--lease', 'scripts/lib/*.mjs', '--dry-run']
    assert.equal(await runKovoDispatch(dry, { env: fx.env, cwd: fx.repo, stdout, stderr }), 0)
    assert.match(stdout.text, /next \[job\] <- base \(lease-wait\)/)
    const code = await runKovoDispatch([...args, '--lease', 'scripts/lib/*.mjs'], {
      env: fx.env,
      cwd: fx.repo,
      stdout,
      stderr,
    })
    assert.equal(code, 0, stderr.text)
    await until(() => lines.some(l => /DAG_APPEND .* id=next /.test(l)), 'pickup')
    const meta = readDagRunMeta(live.dir)
    assert.ok(meta.ok)
    const next = meta.meta.nodes.find(n => n.id === 'next')
    assert.deepEqual([next?.dependsOn, next?.leaseWait], [[], ['base']])
    assert.ok(!ran.includes('next'), 'serialized behind base')
    releaseBase({ exit: 1 })
    const results = await done.finally(() => live.close())
    assert.equal(results.get('base').status, 'failed')
    assert.equal(results.get('next').status, 'ok')
  })
})
