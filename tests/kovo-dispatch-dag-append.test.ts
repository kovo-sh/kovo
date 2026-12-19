/**
 * kovo-dispatch `--append <run-id|latest>`: live append of jobs / mini-DAGs into a running `--dag` batch
 * (scripts/lib/kovo-dispatch-dag-inbox.mts). Real process: the actual CLI runs a `--dag` whose cmd node parks on a
 * release file while a second CLI process appends into it. In-process: every appender rejection, lease
 * auto-chaining, runner re-validation and the final-drain race against the live `runDag` loop. Every run uses an
 * isolated temp KOVO_STATE_DIR.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  dagRunsDir,
  openDagRun,
  readDagRunMeta,
  runDagAppend,
} from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import { dagOwnerRoom } from '../scripts/lib/kovo-dispatch-dag-room.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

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
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-append-')))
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
  const brief = (
    name: string,
    text = 'Add a unit test for the parser seam and keep it deterministic.\n',
  ) => {
    const p = join(root, `${name}.md`)
    writeFileSync(p, text)
    return p
  }
  return { root, repo, state, env, brief }
}

type Fx = ReturnType<typeof fixture>

function sink() {
  let text = ''
  return {
    write: (s: string) => ((text += s), true),
    get text() {
      return text
    },
  }
}

async function append(fx: Fx, args: string[]) {
  const stdout = sink()
  const stderr = sink()
  const code = await runKovoDispatch(args, { env: fx.env, cwd: fx.repo, stdout, stderr })
  return { code, stdout: stdout.text, stderr: stderr.text }
}

function mainRepoOf(repo: string) {
  return dirname(
    execFileSync('git', ['-C', repo, 'rev-parse', '--path-format=absolute', '--git-common-dir'], {
      encoding: 'utf8',
    }).trim(),
  )
}

function deferred() {
  let resolveIt: (v: { exit: number }) => void = () => {}
  const promise = new Promise<{ exit: number }>(r => (resolveIt = r))
  return { promise, resolve: (exit = 0) => resolveIt({ exit }) }
}

/** An in-process live DAG: `runDag` + `openDagRun`, every node parked on its own deferred until released. */
function liveDag(
  fx: Fx,
  nodes: any[],
  {
    pollMs = 20,
    appendWindowSec = 1800,
    now,
  }: { pollMs?: number; appendWindowSec?: number; now?: () => number } = {},
) {
  const lines: string[] = []
  const say = (l: string) => lines.push(l)
  const gates = new Map<string, ReturnType<typeof deferred>>()
  const gate = (id: string) => {
    if (!gates.has(id)) gates.set(id, deferred())
    return gates.get(id)!
  }
  const ran: string[] = []
  const hooks = new Map<string, () => Promise<void>>()
  const live = openDagRun({
    env: fx.env,
    repo: mainRepoOf(fx.repo),
    baseRef: 'HEAD',
    waveTitle: 'wave',
    appendWindowSec,
    normalizeJob,
    UsageError: KovoDispatchUsageError,
    say,
    pollMs,
    ...(now ? { now } : {}),
  })
  const runNode = async (n: any) => {
    ran.push(n.id)
    await hooks.get(n.id)?.()
    return gate(n.id).promise
  }
  const done = runDag(nodes, { runNode, say, live }).finally(() => live.close())
  return { live, lines, gate, ran, hooks, done, nodes }
}

const jobNode = (fx: Fx, id: string, lease?: string[]) => ({
  id,
  kind: 'job',
  dependsOn: [],
  job: normalizeJob({ stream: id, promptFile: fx.brief(id) }, { baseDir: fx.root }),
  // optimistic git concurrency: only an exclusive live node auto-chains an overlapping append
  ...(lease ? { lease, exclusive: true } : {}),
})

const inboxFiles = (dir: string) => readdirSync(join(dir, 'inbox')).filter(f => f.endsWith('.json'))

describe('kovo-dispatch --append (real process)', () => {
  it(
    'appends a mini-DAG into a running --dag: synchronous exit 0, live pickup, one completion summary',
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
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let out = ''
      let err = ''
      runner.child.stdout!.on('data', c => (out += c))
      runner.child.stderr!.on('data', c => (err += c))
      const exited = new Promise<number | null>(r => runner.child.on('close', code => r(code)))
      await until(
        () => /run_id=(\S+)/.test(err) || runner.child.exitCode !== null,
        `run_id line:\n${err}`,
      )
      const runId = /run_id=(\S+)/.exec(err)?.[1]
      assert.ok(runId, err)
      const stamped = readDagRunMeta(join(dagRunsDir(fx.env), runId))
      assert.ok(stamped.ok && stamped.meta.ownerRoom === dagOwnerRoom(env), JSON.stringify(stamped))
      // Another room sharing this checkout never resolves this run as its `latest`.
      const foreign = spawnSync(
        process.execPath,
        [SCRIPT, '--append', 'latest', '--dag', dagFile],
        {
          cwd: fx.repo,
          env: { ...env, KOVO_ROOM_ID: `not-${dagOwnerRoom(env)}` },
          encoding: 'utf8',
        },
      )
      assert.equal(foreign.status, 2, foreign.stderr)
      assert.match(foreign.stderr, /DAG_APPEND_NOT_RUNNING .* \(1 live run\(s\) in other rooms/)
      const extra = join(fx.root, 'extra.json')
      writeFileSync(
        extra,
        JSON.stringify([
          { id: 'side', cmd: 'touch side-ran' },
          { id: 'tail', cmd: 'touch tail-ran', dependsOn: ['hold'] },
        ]),
      )
      const t0 = Date.now()
      const app = spawnSync(process.execPath, [SCRIPT, '--append', 'latest', '--dag', extra], {
        cwd: fx.repo,
        env,
        encoding: 'utf8',
      })
      const wall = Date.now() - t0
      assert.equal(app.status, 0, app.stderr)
      assert.match(
        app.stdout,
        new RegExp(`APPENDED run_id=${runId} jobs=side,tail auto_depends_on=-`),
      )
      checkPerfBudget({
        file: import.meta.filename,
        name: 'dag-append-wall',
        ms: wall,
        budgetMs: 3000,
      })
      // `side` has no upstream: it runs while `hold` is still parked (disjoint work starts immediately).
      await until(() => existsSync(join(fx.repo, 'side-ran')), `side to run:\n${err}`)
      assert.ok(!existsSync(join(fx.repo, 'tail-ran')), 'tail waits for hold')
      writeFileSync(join(fx.repo, 'release'), '')
      const code = await exited
      assert.equal(code, 0, `${out}\n${err}`)
      assert.ok(existsSync(join(fx.repo, 'tail-ran')))
      assert.match(err, /DAG_APPEND run_id=\S+ id=tail kind=cmd after=hold/)
      assert.match(err, /DAG_START id=tail after=hold/)
      assert.equal(out.match(/DAG_DONE exit=/g)?.length, 1, out)
      assert.match(out, /DAG_DONE exit=0 jobs=3 ok=3 failed=0 skipped=0/)
      const meta = readDagRunMeta(join(dagRunsDir(fx.env), runId))
      assert.ok(meta.ok && meta.meta.closed && meta.meta.nodes.every(n => n.status === 'ok'))
      // The dispatcher is gone: its descriptor names a dead pid.
      const late = spawnSync(process.execPath, [SCRIPT, '--append', runId, '--dag', extra], {
        cwd: fx.repo,
        env,
        encoding: 'utf8',
      })
      assert.equal(late.status, 2)
      assert.match(late.stderr, /DAG_APPEND_NOT_RUNNING .*not alive/)
    },
  )
})

describe('kovo-dispatch --append (in-process against a live runDag)', () => {
  it('auto-chains an overlapping lease onto dependsOn, runs it after its upstream, and is fast', async () => {
    const fx = fixture()
    const d = liveDag(fx, [jobNode(fx, 'base', ['scripts/lib/a.mjs'])])
    await until(() => d.ran.includes('base'), 'base start')
    const t0 = performance.now()
    const r = await append(fx, [
      '--append',
      d.live.runId,
      '--stream',
      'next',
      '--prompt-file',
      fx.brief('next'),
      '--lease',
      'scripts/lib/*.mjs',
    ])
    const ms = performance.now() - t0
    assert.equal(r.code, 0, r.stderr)
    assert.match(r.stdout, /APPENDED run_id=\S+ jobs=next auto_depends_on=next:base/)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'dag-append-auto-depends',
      ms,
      budgetMs: 200,
    })
    await until(
      () =>
        d.lines.some(l => /DAG_APPEND .* id=next kind=job after=base auto_depends_on=base/.test(l)),
      'pickup',
    )
    assert.ok(!d.ran.includes('next'), 'serialized behind base')
    d.gate('base').resolve()
    await until(() => d.ran.includes('next'), 'next start')
    d.gate('next').resolve()
    const results = await d.done
    assert.equal(results.get('next')?.status, 'ok')
    assert.deepEqual(
      d.nodes.map(n => n.id),
      ['base', 'next'],
    )
  })

  it('--no-auto-chain rejects the overlap; duplicate stream and unknown dependsOn are rejected; nothing lands', async () => {
    const fx = fixture()
    const d = liveDag(fx, [jobNode(fx, 'base', ['scripts/lib/a.mjs'])])
    const dir = d.live.dir
    const p = fx.brief('x')
    const overlap = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'x',
      '--prompt-file',
      p,
      '--lease',
      'scripts/lib/a.mjs',
      '--no-auto-chain',
    ])
    assert.equal(overlap.code, 2)
    assert.match(
      overlap.stderr,
      /DAG_APPEND_LEASE_OVERLAP: x lease scripts\/lib\/a\.mjs overlaps live node\(s\) base/,
    )
    const dup = await append(fx, ['--append', 'latest', '--stream', 'base', '--prompt-file', p])
    assert.match(dup.stderr, /DAG_APPEND_DUPLICATE: id "base" is already in the DAG/)
    const unknown = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'y',
      '--prompt-file',
      p,
      '--depends-on',
      'ghost',
    ])
    assert.match(unknown.stderr, /dependsOn unknown job "ghost"/)
    const cyc = join(fx.root, 'cyc.json')
    writeFileSync(
      cyc,
      JSON.stringify([
        { id: 'c1', cmd: 'true', dependsOn: ['c2'] },
        { id: 'c2', cmd: 'true', dependsOn: ['c1'] },
      ]),
    )
    assert.match(
      (await append(fx, ['--append', 'latest', '--dag', cyc])).stderr,
      /dependency cycle/,
    )
    assert.deepEqual(inboxFiles(dir), [])
    d.gate('base').resolve()
    await d.done
  })

  it('brief lint, Gemini guardrail and the agent-docs Neon-only lease gate refuse appended jobs', async () => {
    const fx = fixture()
    const d = liveDag(fx, [jobNode(fx, 'base')])
    const homePath = join('/home', 'qa', 'guardian', 'src')
    const lint = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'l1',
      '--prompt-file',
      fx.brief('l1', `Edit ${homePath}/a.ts and add a test.\n`),
    ])
    assert.equal(lint.code, 2)
    assert.match(lint.stderr, /BRIEF_LINT_FAIL stream=l1/)
    const gem = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'g1',
      '--prompt-file',
      fx.brief('g1'),
      '--model',
      'neon',
      '--mode',
      'research',
    ])
    assert.equal(gem.code, 2)
    assert.match(gem.stderr, /GEMINI_RESEARCH_OPT_IN_REQUIRED/)
    const gemOk = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'g1',
      '--prompt-file',
      fx.brief('g1'),
      '--model',
      'neon',
      '--mode',
      'research',
      '--allow-gemini-research',
      '--dry-run',
    ])
    assert.equal(gemOk.code, 0, gemOk.stderr)
    const docs = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'docs',
      '--prompt-file',
      fx.brief('docs'),
      '--lease',
      'AGENTS.md',
    ])
    assert.equal(docs.code, 2)
    assert.match(docs.stderr, /AGENT_DOCS_NEON_ONLY: .* docs lease=AGENTS\.md/)
    // The Neon agent-docs allowance survives: a Neon implement job on a docs-only lease passes admission.
    const neonArgs = [
      '--model',
      'neon',
      '--lease',
      'AGENTS.md',
      '--allow-gemini-implement',
      '--dry-run',
    ]
    const neon = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'docs',
      '--prompt-file',
      fx.brief('docs'),
      ...neonArgs,
    ])
    assert.equal(neon.code, 0, neon.stderr)
    assert.deepEqual(inboxFiles(d.live.dir), [])
    d.gate('base').resolve()
    await d.done
  })

  it('--dry-run prints the validated plan without writing to the inbox', async () => {
    const fx = fixture()
    const d = liveDag(fx, [jobNode(fx, 'base', ['src/a.ts'])])
    const r = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'dry',
      '--prompt-file',
      fx.brief('dry'),
      '--lease',
      'src/**',
      '--dry-run',
    ])
    assert.equal(r.code, 0, r.stderr)
    assert.match(r.stdout, /APPEND_DRY_RUN run_id=\S+ jobs=dry auto_depends_on=dry:base/)
    assert.match(r.stdout, /dry \[job\] <- base/)
    assert.deepEqual(inboxFiles(d.live.dir), [])
    d.gate('base').resolve()
    await d.done
  })

  it('an append window that expired, a closed run, a dead pid and no run at all are rejected', async () => {
    const fx = fixture()
    assert.match(
      (await append(fx, ['--append', 'latest', '--stream', 'a', '--prompt-file', fx.brief('a')]))
        .stderr,
      /DAG_APPEND_NOT_RUNNING no live --dag run/,
    )
    const expired = liveDag(fx, [jobNode(fx, 'base')], {
      appendWindowSec: 1,
      now: () => Date.now() - 60_000,
    })
    const r = await append(fx, [
      '--append',
      expired.live.runId,
      '--stream',
      'a',
      '--prompt-file',
      fx.brief('a'),
    ])
    assert.equal(r.code, 2)
    assert.match(r.stderr, /DAG_APPEND_CLOSED run \S+ append window closed/)
    expired.gate('base').resolve()
    await expired.done
    assert.match(
      (
        await append(fx, [
          '--append',
          expired.live.runId,
          '--stream',
          'a',
          '--prompt-file',
          fx.brief('a'),
        ])
      ).stderr,
      /DAG_APPEND_CLOSED run \S+ is draining \/ closed/,
    )
    // A descriptor left by a crashed dispatcher (pid gone) is never a live target, and the next --dag prunes it.
    const deadPid = spawnSync(process.execPath, ['-e', '0']).pid!
    const meta = JSON.parse(readFileSync(join(expired.live.dir, 'meta.json'), 'utf8'))
    const ghost = join(dagRunsDir(fx.env), 'ghost-run')
    mkdirSync(join(ghost, 'inbox'), { recursive: true })
    writeFileSync(
      join(ghost, 'meta.json'),
      JSON.stringify({
        ...meta,
        runId: 'ghost-run',
        pid: deadPid,
        closed: false,
        closedTs: null,
        appendDeadlineTs: Date.now() + 60_000,
      }),
    )
    assert.match(
      (await append(fx, ['--append', 'ghost-run', '--stream', 'a', '--prompt-file', fx.brief('a')]))
        .stderr,
      /DAG_APPEND_NOT_RUNNING run ghost-run: dispatcher pid \d+ is not alive/,
    )
    const next = liveDag(fx, [jobNode(fx, 'solo')])
    assert.ok(
      next.lines.some(l => l.includes('DAG_RUN_PRUNED run_id=ghost-run reason=dead-pid')),
      next.lines.join('\n'),
    )
    assert.ok(!existsSync(ghost))
    next.gate('solo').resolve()
    await next.done
  })

  it('final-drain race: an append landing after the last poll is still picked up before the run exits', async () => {
    const fx = fixture()
    const d = liveDag(fx, [jobNode(fx, 'last')], { pollMs: 60_000 }) // the poller never fires: only settle() drains
    d.hooks.set('last', async () => {
      const r = await append(fx, [
        '--append',
        d.live.runId,
        '--stream',
        'late',
        '--prompt-file',
        fx.brief('late'),
      ])
      assert.equal(r.code, 0, r.stderr)
      d.gate('last').resolve()
    })
    d.hooks.set('late', async () => d.gate('late').resolve())
    const results = await d.done
    assert.equal(results.get('late')?.status, 'ok')
    assert.ok(
      d.lines.some(l => /DAG_APPEND .* id=late/.test(l)),
      d.lines.join('\n'),
    )
    const meta = readDagRunMeta(d.live.dir)
    assert.ok(meta.ok && meta.meta.closed)
  })

  it('the runner re-validates at pickup: a second append racing the same stream is rejected, not double-run', async () => {
    const fx = fixture()
    const d = liveDag(fx, [jobNode(fx, 'base')], { pollMs: 60_000 })
    const a = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'twin',
      '--prompt-file',
      fx.brief('twin'),
    ])
    const b = await append(fx, [
      '--append',
      'latest',
      '--stream',
      'twin',
      '--prompt-file',
      fx.brief('twin'),
    ])
    assert.equal(a.code, 0, a.stderr)
    assert.equal(b.code, 0, b.stderr) // neither was ingested yet when each appender checked
    d.hooks.set('twin', async () => d.gate('twin').resolve())
    d.gate('base').resolve()
    const results = await d.done
    assert.equal(results.get('twin')?.status, 'ok')
    assert.equal(d.ran.filter(id => id === 'twin').length, 1)
    assert.ok(
      d.lines.some(l => /DAG_APPEND_REJECTED .*DAG_APPEND_DUPLICATE: id \\"twin\\"/.test(l)),
      d.lines.join('\n'),
    )
  })

  it('appender withdraws its record when the run closed between its check and its write', () => {
    const fx = fixture()
    const d = liveDag(fx, [jobNode(fx, 'base')], { pollMs: 60_000 })
    const metaPath = join(d.live.dir, 'meta.json')
    const stdout = sink()
    const stderr = sink()
    let reads = 0
    const code = runDagAppend(
      ['--append', d.live.runId, '--stream', 'w', '--prompt-file', fx.brief('w')],
      {
        env: fx.env,
        cwd: fx.repo,
        stdout,
        stderr,
        normalizeJob,
        UsageError: KovoDispatchUsageError,
        branchPrefix: 'agents/',
        runModels: (j: { model: string }) => [j.model],
        resolveRepoContext: () => {
          reads++
          return {
            repoRoot: fx.repo,
            mainRepo: mainRepoOf(fx.repo),
            worktreesDir: join(fx.root, 'wt'),
            worktreeByBranch: new Map(),
          }
        },
        // The clock is read after the live check: flip meta.closed exactly between the check and the inbox write.
        now: (() => {
          let n = 0
          return () => {
            if (++n === 2)
              writeFileSync(
                metaPath,
                JSON.stringify({ ...JSON.parse(readFileSync(metaPath, 'utf8')), closed: true }),
              )
            return Date.now()
          }
        })(),
      },
    )
    assert.equal(reads, 1)
    assert.equal(code, 2, stdout.text)
    assert.match(
      stderr.text,
      /DAG_APPEND_CLOSED run \S+ closed while appending \(record withdrawn\)/,
    )
    assert.deepEqual(inboxFiles(d.live.dir), [])
    d.gate('base').resolve()
    return d.done
  })
})

describe('kovo-dispatch --append latest is room-scoped', () => {
  const inRoom = (fx: Fx, env: Record<string, string>): Fx => ({
    ...fx,
    env: { ...fx.env, ...env },
  })
  const dryAppend = (fx: Fx, target: string, ...extra: string[]) =>
    append(fx, [
      '--append',
      target,
      '--stream',
      'probe',
      '--prompt-file',
      fx.brief('probe'),
      '--lease',
      'scripts/lib/a.mjs',
      '--dry-run',
      ...extra,
    ])

  it("Room A's latest resolves Room A's own DAG (and chains on its leases) even when Room B started a newer one", async () => {
    const fx = fixture()
    const roomA = inRoom(fx, { KOVO_ROOM_ID: 'room-a' })
    const roomB = inRoom(fx, { PINO_ROOM: 'room-b' }) // PINO_ROOM is the fallback room id
    const a = liveDag(roomA, [jobNode(fx, 'a-base', ['scripts/lib/a.mjs'])])
    const b = liveDag(roomB, [jobNode(fx, 'b-base', ['scripts/lib/a.mjs'])], {
      now: () => Date.now() + 60_000, // strictly newer start
    })
    const metaOf = (dir: string) => {
      const read = readDagRunMeta(dir)
      assert.ok(read.ok, JSON.stringify(read))
      return read.meta
    }
    assert.equal(metaOf(a.live.dir).ownerRoom, 'room-a')
    assert.equal(metaOf(b.live.dir).ownerRoom, 'room-b')
    assert.ok(metaOf(b.live.dir).startTs > metaOf(a.live.dir).startTs)
    const t0 = performance.now()
    const ra = await dryAppend(roomA, 'latest')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'dry-append-latest-room',
      ms: performance.now() - t0,
      budgetMs: 1000,
    })
    assert.equal(ra.code, 0, ra.stderr)
    assert.match(
      ra.stdout,
      new RegExp(`APPEND_DRY_RUN run_id=${a.live.runId} .*auto_depends_on=probe:a-base`),
    )
    const rb = await dryAppend(roomB, 'latest')
    assert.equal(rb.code, 0, rb.stderr)
    assert.match(
      rb.stdout,
      new RegExp(`APPEND_DRY_RUN run_id=${b.live.runId} .*auto_depends_on=probe:b-base`),
    )
    // A real (non-dry) latest append from Room A lands in Room A's inbox, never Room B's.
    const real = await append(roomA, [
      '--append',
      'latest',
      '--stream',
      'a-next',
      '--prompt-file',
      fx.brief('a-next'),
    ])
    assert.equal(real.code, 0, real.stderr)
    assert.match(real.stdout, new RegExp(`APPENDED run_id=${a.live.runId} jobs=a-next`))
    assert.deepEqual(inboxFiles(b.live.dir), [])
    await until(() => a.ran.includes('a-next'), 'a-next pickup in room A')
    for (const id of ['a-base', 'a-next']) a.gate(id).resolve()
    b.gate('b-base').resolve()
    await Promise.all([a.done, b.done])
  })

  it('a room with no live run fails DAG_APPEND_NOT_RUNNING unless --any-room; an explicit run id ignores rooms', async () => {
    const fx = fixture()
    const roomA = inRoom(fx, { KOVO_ROOM_ID: 'room-a' })
    const roomC = inRoom(fx, { KOVO_ROOM_ID: 'room-c', PINO_ROOM: 'room-a' }) // KOVO_ROOM_ID wins over PINO_ROOM
    const older = liveDag(roomA, [jobNode(fx, 'a-old')], { now: () => Date.now() - 1000 })
    const a = liveDag(roomA, [jobNode(fx, 'a-base', ['scripts/lib/a.mjs'])])
    // A descriptor written before room scoping (no ownerRoom) by a live dispatcher: only --any-room may pick it.
    const legacy = join(dagRunsDir(fx.env), 'legacy-run')
    mkdirSync(join(legacy, 'inbox'), { recursive: true })
    const { ownerRoom: _drop, ...pre } = JSON.parse(
      readFileSync(join(older.live.dir, 'meta.json'), 'utf8'),
    )
    writeFileSync(
      join(legacy, 'meta.json'),
      JSON.stringify({ ...pre, runId: 'legacy-run', startTs: Date.now() + 60_000 }),
    )
    const legacyMeta = readDagRunMeta(legacy)
    assert.ok(legacyMeta.ok && legacyMeta.meta.ownerRoom === null, JSON.stringify(legacyMeta))

    const miss = await dryAppend(roomC, 'latest')
    assert.equal(miss.code, 2, miss.stdout)
    assert.match(
      miss.stderr,
      /DAG_APPEND_NOT_RUNNING no live --dag run for \S+ in room "room-c" \(3 live run\(s\) in other rooms; pass --any-room/,
    )
    const none = await dryAppend(
      inRoom(fixture(), { KOVO_ROOM_ID: 'room-c' }),
      'latest',
      '--any-room',
    )
    assert.equal(none.code, 2)
    assert.match(none.stderr, /DAG_APPEND_NOT_RUNNING no live --dag run for \S+ in any room$/m)

    const any = await dryAppend(roomC, 'latest', '--any-room')
    assert.equal(any.code, 0, any.stderr)
    assert.match(any.stdout, /APPEND_DRY_RUN run_id=legacy-run /)
    const own = await dryAppend(roomA, 'latest')
    assert.match(
      own.stdout,
      new RegExp(`APPEND_DRY_RUN run_id=${a.live.runId} .*auto_depends_on=probe:a-base`),
    )
    const exact = await dryAppend(roomC, older.live.runId)
    assert.equal(exact.code, 0, exact.stderr)
    assert.match(exact.stdout, new RegExp(`APPEND_DRY_RUN run_id=${older.live.runId} `))
    assert.deepEqual(
      [older, a].flatMap(d => inboxFiles(d.live.dir)),
      [],
    )
    older.gate('a-old').resolve()
    a.gate('a-base').resolve()
    await Promise.all([older.done, a.done])
  })
})

describe('R3-05 reviewer router: --review-model / DAG "reviewModel"', () => {
  it('normalizeJob keeps auto|opus|neon per job and rejects any other reviewer', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-review-model-')))
    roots.push(root)
    const job = (reviewModel: unknown) =>
      normalizeJob(
        { stream: 'rm', promptFile: 'b.md', reviewModel },
        { baseDir: root, where: 'dag' },
      )
    for (const m of ['auto', 'opus', 'neon']) assert.equal(job(m).reviewModel, m)
    assert.equal(
      'reviewModel' in normalizeJob({ stream: 'rm', promptFile: 'b.md' }, { baseDir: root }),
      false,
    )
    assert.throws(
      () => job('fable'),
      /dag \(rm\) reviewModel must be one of auto\|opus\|neon \(got "fable"\)/,
    )
  })

  it('real process: --review-model rides the dry-run plan (a per-job "reviewModel" wins); a bad value exits 2', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-review-model-cli-')))
    roots.push(root)
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    const g = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
    g('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    g('add', '-A')
    g('commit', '-q', '-m', 'init')
    const brief = join(root, 'brief.md')
    writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
    const dag = join(root, 'dag.json')
    const node = { promptFile: brief, kernelReview: true, allowKernel: true }
    writeFileSync(
      dag,
      JSON.stringify([
        { ...node, stream: 'rm-a' },
        { ...node, stream: 'rm-b', reviewModel: 'opus' },
      ]),
    )
    const run = (...args: string[]) =>
      spawnSync(process.execPath, [SCRIPT, ...args, '--pool', 'local', '--dry-run', '--json'], {
        cwd: repo,
        encoding: 'utf8',
        env: { ...process.env, KOVO_POOL_OFF: '1', CI: '', KOVO_STATE_DIR: join(root, 'state') },
        timeout: 15_000,
      })
    const ok = run('--dag', dag, '--review-model', 'neon')
    assert.equal(ok.status, 0, ok.stderr)
    const jobs = JSON.parse(ok.stdout).jobs as Array<{ stream: string; reviewModel?: string }>
    assert.deepEqual(
      jobs.map(j => [j.stream, j.reviewModel]),
      [
        ['rm-a', 'neon'],
        ['rm-b', 'opus'],
      ],
    )
    const bad = run('--dag', dag, '--review-model', 'fable')
    assert.equal(bad.status, 2, bad.stdout)
    assert.match(bad.stderr, /--review-model must be one of auto\|opus\|neon \(got "fable"\)/)
  })
})
