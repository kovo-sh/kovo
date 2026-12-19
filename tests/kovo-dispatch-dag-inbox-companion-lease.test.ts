/**
 * `--append` keeps the pre-dispatch companion lease expansion (`orderConcurrentLeases` returns the expanded
 * nodes; scripts/lib/kovo-dispatch-dag-inbox.mts `planAppend`). The lease an appended implement node actually runs
 * with (runNode / meta.json, read by the lease audit and landing gate) must carry the companion files the
 * COMPANION_LEASE_PRE_DISPATCH_ADDED line claims, and a companion file a busy live node holds is never handed out.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { dagRunsDir, openDagRun, readDagRunMeta } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
type Fn = (...a: any[]) => any
const lib = (rel: string) => new URL(`../scripts/${rel}`, import.meta.url).href
const { normalizeJob, runKovoDispatch } = (await import(lib('kovo-dispatch.mjs'))) as Record<
  string,
  Fn
>
const { runDag } = (await import(lib('lib/kovo-dispatch-dag.mjs'))) as Record<string, Fn>
const { KovoDispatchUsageError } = (await import(lib('lib/kovo-dispatch-results.mjs'))) as {
  KovoDispatchUsageError: new (message: string) => Error
}

const TRIGGER = 'src/server/verify/coding-prove/oracle-spec-*.ts'
const COMPANION = 'tests/oracle-spec-registry-split-parity.test.ts'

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

/** A git repo holding a companion-rule trigger file and its companion pin. */
function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-companion-')))
  roots.push(root)
  const repo = join(root, 'repo')
  for (const d of ['src/server/verify/coding-prove', 'tests'])
    mkdirSync(join(repo, d), { recursive: true })
  writeFileSync(join(repo, 'src/server/verify/coding-prove/oracle-spec-a.ts'), 'export {}\n')
  writeFileSync(join(repo, COMPANION), '\n')
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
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

/** In-process live DAG whose runNode records the lease each node actually runs with, parked until released. */
function liveDag(fx: Fx, nodes: any[]) {
  const lines: string[] = []
  const say = (l: string) => lines.push(l)
  const ranWith = new Map<string, string[] | undefined>()
  const gates = new Map<string, () => void>()
  const live = openDagRun({
    env: fx.env,
    repo: fx.repo,
    baseRef: 'HEAD',
    waveTitle: 'wave',
    appendWindowSec: 1800,
    normalizeJob,
    UsageError: KovoDispatchUsageError,
    say,
    pollMs: 20,
  })
  const runNode = (n: any) => {
    ranWith.set(n.id, n.lease)
    return new Promise(r => gates.set(n.id, () => r({ exit: 0 })))
  }
  const done = runDag(nodes, { runNode, say, live }).finally(() => live.close())
  const release = (id: string) => gates.get(id)!()
  return { live, lines, ranWith, release, done }
}

const jobNode = (fx: Fx, id: string, lease?: string[]) => ({
  id,
  kind: 'job',
  dependsOn: [],
  job: normalizeJob({ stream: id, promptFile: fx.brief(id) }, { baseDir: fx.root }),
  ...(lease ? { lease } : {}),
})

async function append(fx: Fx, args: string[]) {
  let stderr = ''
  const sink = { write: () => true }
  const err = { write: (s: string) => ((stderr += s), true) }
  const code = await runKovoDispatch(args, { env: fx.env, cwd: fx.repo, stdout: sink, stderr: err })
  return { code, stderr }
}

describe('kovo-dispatch --append companion lease expansion', () => {
  it('the appended implement node runs with the companion file it was told it got', async () => {
    const fx = fixture()
    const d = liveDag(fx, [jobNode(fx, 'hold')])
    await until(() => d.ranWith.has('hold'), 'hold start')
    const r = await append(fx, [
      '--append',
      d.live.runId,
      '--stream',
      'next',
      '--prompt-file',
      fx.brief('next'),
      '--lease',
      TRIGGER,
    ])
    assert.equal(r.code, 0, r.stderr)
    await until(() => d.ranWith.has('next'), `next start:\n${d.lines.join('\n')}`)
    assert.deepEqual(d.ranWith.get('next'), [TRIGGER, COMPANION])
    assert.ok(
      d.lines.some(l =>
        l.includes(`COMPANION_LEASE_PRE_DISPATCH_ADDED job=next files=${COMPANION}`),
      ),
      d.lines.join('\n'),
    )
    d.release('hold')
    d.release('next')
    await d.done
  })

  it('a companion file a busy live node leases is skipped as held, not handed to a concurrent append', async () => {
    const fx = fixture()
    const d = liveDag(fx, [jobNode(fx, 'base', [COMPANION])])
    await until(() => d.ranWith.has('base'), 'base start')
    const r = await append(fx, [
      '--append',
      d.live.runId,
      '--stream',
      'next',
      '--prompt-file',
      fx.brief('next'),
      '--lease',
      TRIGGER,
    ])
    assert.equal(r.code, 0, r.stderr)
    await until(() => d.ranWith.has('next'), `next start:\n${d.lines.join('\n')}`)
    assert.deepEqual(d.ranWith.get('next'), [TRIGGER])
    assert.ok(
      d.lines.some(l =>
        l.includes(
          `COMPANION_LEASE_PRE_DISPATCH_SKIPPED job=next files=${COMPANION} reason=held holders=base`,
        ),
      ),
      d.lines.join('\n'),
    )
    d.release('base')
    d.release('next')
    await d.done
  })

  it(
    'real process: the live run records the expanded lease for an appended node',
    { timeout: 15_000 },
    async t => {
      const fx = fixture()
      const dagFile = join(fx.root, 'dag.json')
      writeFileSync(
        dagFile,
        JSON.stringify([{ id: 'hold', cmd: 'while [ ! -f release ]; do sleep 0.05; done' }]),
      )
      const env = { ...process.env, ...fx.env, KOVO_POOL_OFF: '1', CI: '' }
      const runner = spawnDisposable(t, process.execPath, [SCRIPT, '--dag', dagFile], {
        cwd: fx.repo,
        env,
        stdio: ['ignore', 'ignore', 'pipe'],
      })
      let err = ''
      runner.child.stderr!.on('data', c => (err += c))
      const exited = new Promise(r => runner.child.on('close', r))
      await until(
        () => /run_id=(\S+)/.test(err) || runner.child.exitCode !== null,
        `run_id:\n${err}`,
      )
      const runId = /run_id=(\S+)/.exec(err)![1]!
      const extra = join(fx.root, 'extra.json')
      writeFileSync(
        extra,
        JSON.stringify([
          {
            id: 'next',
            stream: 'next',
            promptFile: fx.brief('next'),
            lease: [TRIGGER],
            dependsOn: ['hold'],
          },
        ]),
      )
      const app = spawnSync(process.execPath, [SCRIPT, '--append', runId, '--dag', extra], {
        cwd: fx.repo,
        env,
        encoding: 'utf8',
      })
      assert.equal(app.status, 0, app.stderr)
      const leaseOf = () => {
        const m = readDagRunMeta(join(dagRunsDir(fx.env), runId))
        return m.ok ? m.meta.nodes.find(n => n.id === 'next')?.lease : undefined
      }
      await until(() => leaseOf() !== undefined, `pickup:\n${err}`)
      assert.deepEqual(leaseOf(), [TRIGGER, COMPANION])
      assert.match(
        err,
        new RegExp(`COMPANION_LEASE_PRE_DISPATCH_ADDED job=next files=${COMPANION}`),
      )
      runner.child.kill('SIGTERM') // `next` stays parked behind `hold`: no worker is ever launched
      await exited
    },
  )
})
