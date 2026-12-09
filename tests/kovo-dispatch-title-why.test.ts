/**
 * ACT-TITLES: optional display-only `--title` / `--why` (and batch `--wave-title` / manifest `{ title, jobs }`)
 * on kovo-dispatch + dispatch-worker. Labels are sanitized to one line, echoed JSON-quoted on start lines,
 * carried in dry-run plans, exported to the job node, and persisted on the worker-registry entry. Omitting
 * them keeps plans / argv / start lines unchanged. Hermetic: temp git repos, injected runBatch / runDispatch.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const imp = async (...p: string[]) =>
  (await import(pathToFileURL(join(REPO_ROOT, 'scripts', ...p)).href)) as Record<string, any>
const kd = await imp('kovo-dispatch.mjs')
const dw = await imp('dispatch-worker.mjs')
const labels = await imp('lib', 'dispatch-title-why.mjs')

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-title-why-')))
  tmpRoots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync(
    'git',
    ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args],
    {
      encoding: 'utf8',
    },
  ).trim()

function makeRepo() {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(
    join(root, 'brief.md'),
    'Summarize the dispatcher log format for the activity panel.\n',
  )
  return { root, repo, brief: join(root, 'brief.md') }
}

const capture = () => {
  const io = { text: '' }
  return { io, w: { write: (c: string) => ((io.text += c), true) } }
}

async function run(argv: string[], cwd: string, extra: Record<string, unknown> = {}) {
  const out = capture()
  const err = capture()
  const code = await kd.runKovoDispatch(argv, {
    env: { ...process.env, KOVO_POOL_OFF: '1', CI: '' },
    cwd,
    stdout: out.w,
    stderr: err.w,
    ...extra,
  })
  return { code, stdout: out.io.text, stderr: err.io.text }
}

const MULTILINE_TITLE = 'Add readable\n  activity\ttitles'
const QUOTE_WHY = 'Pino shows "what" & why\r\nnot slugs'

describe('dispatch-title-why helpers', () => {
  it('sanitizes to one line and JSON-quotes', () => {
    assert.equal(labels.sanitizeLabel(MULTILINE_TITLE), 'Add readable activity titles')
    assert.equal(
      labels.labelLogFields({ title: MULTILINE_TITLE, why: QUOTE_WHY }),
      ' title="Add readable activity titles" why="Pino shows \\"what\\" & why not slugs"',
    )
    assert.equal(labels.labelLogFields({}), '')
    assert.deepEqual(
      labels.normalizeLabels({ title: ' \n ' }, 'x'),
      {},
      'blank-after-sanitize labels are dropped',
    )
    assert.throws(() => labels.normalizeLabels({ why: 3 }, 'x'), /why must be a string/)
  })
})

describe('kovo-dispatch --title / --why', () => {
  it('single job: --dry-run plan carries sanitized title/why; job command exports them; worker argv forwards them', async () => {
    const { repo, brief } = makeRepo()
    const r = await run(
      [
        '--stream',
        'act-titles',
        '--prompt-file',
        brief,
        '--mode',
        'research',
        '--title',
        MULTILINE_TITLE,
        '--why',
        QUOTE_WHY,
        '--dry-run',
      ],
      repo,
    )
    assert.equal(r.code, 0, r.stderr)
    const job = JSON.parse(r.stdout).jobs[0]
    assert.equal(job.title, 'Add readable activity titles')
    assert.equal(job.why, 'Pino shows "what" & why not slugs')
    assert.match(
      job.runBatchJob.cmd,
      /^KOVO_WORKER_TITLE='Add readable activity titles'; export KOVO_WORKER_TITLE$/m,
    )
    assert.match(job.runBatchJob.cmd, /^KOVO_WORKER_WHY=.*; export KOVO_WORKER_WHY$/m)
    assert.deepEqual(job.worker.argv.slice(-4), [
      '--title',
      'Add readable activity titles',
      '--why',
      'Pino shows "what" & why not slugs',
    ])
  })

  it('backward compatible: no labels -> no plan keys, no extra argv, label env is unset on the node', async () => {
    const { repo, brief } = makeRepo()
    const r = await run(
      ['--stream', 'plain', '--prompt-file', brief, '--mode', 'research', '--dry-run'],
      repo,
    )
    assert.equal(r.code, 0, r.stderr)
    const plan = JSON.parse(r.stdout)
    const job = plan.jobs[0]
    assert.ok(!('title' in job) && !('why' in job) && !('waveTitle' in plan))
    assert.ok(!job.worker.argv.includes('--title'))
    assert.match(
      job.runBatchJob.cmd,
      /^unset KOVO_WORKER_TITLE$/m,
      'nested dispatches never inherit a parent title',
    )
    assert.match(job.runBatchJob.cmd, /^unset KOVO_WORKER_WHY$/m)
  })

  it('--dag array accepts per-job title/why; object manifest { title, jobs } sets the wave title', async () => {
    const { root, repo } = makeRepo()
    const jobs = [
      {
        stream: 'b-one',
        promptFile: 'brief.md',
        mode: 'research',
        title: 'First job',
        why: 'Explain the first thing',
      },
      { stream: 'b-two', promptFile: 'brief.md', mode: 'research' },
    ]
    writeFileSync(join(root, 'arr.json'), JSON.stringify(jobs))
    const a = await run(['--dag', join(root, 'arr.json'), '--dry-run', '--json'], repo)
    assert.equal(a.code, 0, a.stderr)
    const pa = JSON.parse(a.stdout)
    assert.deepEqual(
      [pa.jobs[0].title, pa.jobs[0].why, pa.jobs[1].title],
      ['First job', 'Explain the first thing', undefined],
    )
    assert.equal(pa.waveTitle, undefined)

    writeFileSync(join(root, 'obj.json'), JSON.stringify({ title: 'Activity\npanel wave', jobs }))
    const o = await run(['--dag', join(root, 'obj.json'), '--dry-run', '--json'], repo)
    assert.equal(o.code, 0, o.stderr)
    assert.equal(JSON.parse(o.stdout).waveTitle, 'Activity panel wave')
    const w = await run(
      ['--dag', join(root, 'obj.json'), '--wave-title', 'CLI wins', '--dry-run', '--json'],
      repo,
    )
    assert.equal(JSON.parse(w.stdout).waveTitle, 'CLI wins')

    writeFileSync(join(root, 'bad.json'), JSON.stringify({ title: 'x', jobs, extra: 1 }))
    const bad = await run(['--dag', join(root, 'bad.json'), '--dry-run'], repo)
    assert.equal(bad.code, 2)
    assert.match(bad.stderr, /unknown key\(s\): extra/)
  })

  it('--dag accepts title/why on job and cmd entries and shows them in the dry-run plan', async () => {
    const { root, repo } = makeRepo()
    const dag = {
      title: 'DAG wave',
      jobs: [
        { id: 'prep', cmd: 'true', title: 'Prep step', why: 'Warm caches' },
        {
          stream: 'd-job',
          promptFile: 'brief.md',
          mode: 'research',
          dependsOn: ['prep'],
          title: 'Do the job',
        },
      ],
    }
    writeFileSync(join(root, 'dag.json'), JSON.stringify(dag))
    const r = await run(['--dag', join(root, 'dag.json'), '--dry-run'], repo)
    assert.equal(r.code, 0, r.stderr)
    assert.match(r.stdout, /DAG dry-run .* wave_title="DAG wave"/)
    assert.match(r.stdout, /prep \[cmd\] true title="Prep step" why="Warm caches"/)
    assert.match(r.stdout, /d-job \[research\/opus\] title="Do the job"/)
  })

  it('[kovo-dispatch] start echoes wave_title + quoted labels (single line on solo, spawn lines on batch)', async () => {
    const { root, repo, brief } = makeRepo()
    const runBatch = async () => ({ jobs: [] })
    const solo = await run(
      [
        '--stream',
        'solo',
        '--prompt-file',
        brief,
        '--mode',
        'research',
        '--title',
        MULTILINE_TITLE,
        '--why',
        QUOTE_WHY,
      ],
      repo,
      {
        runBatch,
        readUsageQuota: () => null,
      },
    )
    const start = solo.stderr.split('\n').find(l => l.startsWith('[kovo-dispatch] start '))
    assert.match(
      start ?? '',
      / solo:research\/opus title="Add readable activity titles" why="Pino shows \\"what\\" & why not slugs"$/,
    )

    writeFileSync(
      join(root, 'b.json'),
      JSON.stringify({
        title: 'Wave A',
        jobs: [
          { stream: 's-a', promptFile: 'brief.md', mode: 'research', title: 'Job A' },
          { stream: 's-b', promptFile: 'brief.md', mode: 'research' },
        ],
      }),
    )
    const batch = await run(['--dag', join(root, 'b.json')], repo, {
      runBatch,
      readUsageQuota: () => null,
    })
    assert.match(batch.stderr, /^\[kovo-dispatch\] start jobs=2 .* wave_title="Wave A" s-a:/m)
    assert.match(batch.stderr, /^\[kovo-dispatch\] spawn job=s-a title="Job A"$/m)
    assert.doesNotMatch(batch.stderr, /spawn job=s-b/)

    const plain = await run(
      ['--stream', 'plain', '--prompt-file', brief, '--mode', 'research'],
      repo,
      { runBatch, readUsageQuota: () => null },
    )
    assert.match(plain.stderr, /^\[kovo-dispatch\] start jobs=1 [^\n]* plain:research\/opus$/m)
  })

  it('worker-exec turns exported label env into dispatch-worker --title/--why and strips the env copies', async () => {
    const { repo } = makeRepo()
    const base = git(repo, 'rev-parse', 'HEAD')
    const seen: Record<string, any> = {}
    const sink = { write: () => true }
    const code = await kd.runWorkerExec(
      [
        '--stream',
        'wx',
        '--mode',
        'research',
        '--model',
        'opus',
        '--base',
        base,
        '--prompt-b64',
        'eA==',
      ],
      {
        cwd: repo,
        env: { ...process.env, KOVO_WORKER_TITLE: 'Exec\ntitle', KOVO_WORKER_WHY: 'Exec why' },
        stdout: sink,
        stderr: sink,
        runDispatch: async (argv: string[], d: any) => {
          seen.argv = argv
          seen.envTitle = d.env.KOVO_WORKER_TITLE
          return { exitCode: 0, text: 'ok' }
        },
        registerWorkerStart: () => null,
        registerWorkerExit: () => {},
      },
    )
    assert.equal(code, 0)
    assert.deepEqual(seen.argv.slice(-4), ['--title', 'Exec title', '--why', 'Exec why'])
    assert.equal(seen.envTitle, undefined)
  })
})

describe('dispatch-worker --title / --why', () => {
  const opts = {
    tier: 'security-adjacent',
    mode: 'implement',
    fallback: 'handoff',
    expectedModel: 'claude-opus-5-5',
  }
  const workerRepo = () => {
    const repo = join(tmp(), 'wt')
    mkdirSync(repo)
    git(repo, 'init', '-q', '-b', 'agents/title-reg')
    git(repo, 'commit', '-q', '--allow-empty', '-m', 'i')
    return repo
  }

  it('parses flags, echoes sanitized quoted labels on the start line; env fallback; none -> unchanged line', async () => {
    assert.equal(dw.parseArgs(['--prompt', 'p', '--title', 'T'])['title'], 'T')
    const startLine = async (o: Record<string, unknown>, env: Record<string, string> = {}) => {
      const err = capture()
      await dw.runDispatch(
        { prompt: 'p', worktree: workerRepo(), ...opts, ...o },
        {
          stdout: { write: () => true },
          stderr: err.w,
          env: { PATH: process.env.PATH ?? '', KOVO_WORKER_MEM_CAP: '0', ...env },
        },
      )
      return err.io.text.split('\n').find(l => l.startsWith('[dispatch-worker] start ')) ?? ''
    }
    assert.match(
      await startLine({ title: MULTILINE_TITLE, why: QUOTE_WHY }),
      / title="Add readable activity titles" why="Pino shows \\"what\\" & why not slugs"$/,
    )
    assert.match(await startLine({}, { KOVO_WORKER_TITLE: 'From env' }), / title="From env"$/)
    assert.match(
      await startLine({ title: 'Flag' }, { KOVO_WORKER_TITLE: 'From env' }),
      / title="Flag"$/,
    )
    assert.doesNotMatch(await startLine({}), /title=|why=/)
  })

  it('--dry-run plan includes title/why', async () => {
    const out = capture()
    await dw.runDispatch(
      [
        '--prompt',
        'p',
        '--worktree',
        workerRepo(),
        '--dry-run',
        '--title',
        'Dry',
        '--why',
        'Plan it',
      ],
      {
        stdout: out.w,
        stderr: { write: () => true },
        env: { PATH: process.env.PATH ?? '', KOVO_WORKER_MEM_CAP: '0' },
      },
    )
    const plan = JSON.parse(out.io.text)
    assert.deepEqual([plan.title, plan.why], ['Dry', 'Plan it'])
  })

  it('registerWorkerStart persists title/why on the worker-registry entry (omitted when absent)', () => {
    const state = tmp()
    const env = { PATH: process.env.PATH ?? '', KOVO_STATE_DIR: state }
    const spawnImpl = () => ({ on() {}, unref() {} })
    const entry = (h: { path: string; stream: string }) =>
      JSON.parse(readFileSync(h.path, 'utf8')).workers[h.stream]
    const h = dw.registerWorkerStart(
      { worktree: workerRepo(), opts: { ...opts, title: 'Reg title', why: 'Reg why' } },
      { env, spawnImpl },
    )
    assert.ok(h)
    assert.deepEqual([entry(h).title, entry(h).why], ['Reg title', 'Reg why'])
    const h2 = dw.registerWorkerStart({ worktree: workerRepo(), opts }, { env, spawnImpl })
    assert.equal(h2.stream, h.stream, 'same branch -> same registry key (re-dispatch of a stream)')
    assert.ok(
      !('title' in entry(h2)) && !('why' in entry(h2)),
      'a stale title/why from the previous run is cleared',
    )
  })
})
