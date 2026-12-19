// One landing verdict, one answer: a DAG node the landing gate (`landWithLeaseGate`) admitted and landed is judged by
// that verdict in the post-run audit (`auditNodeLease`), including the files a clean ENQUEUE_AUTOFIX commit
// regenerated (exempt at landing, unrecognizable once the branch is on main). Hard-fence files still fail both.

import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lease = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag-lease.mjs')).href
)) as Rec
const kd = (await import(pathToFileURL(join(REPO_ROOT, 'scripts/kovo-dispatch.mjs')).href)) as Rec

const TIMINGS = 'scripts/fast-test-timings.json'
const AUTOFIX = [
  '-c',
  'user.name=kovo-enqueue-autofix',
  '-c',
  'user.email=enqueue-autofix@localhost',
]
const SOFT = ['src/other/x.ts', 'scripts/other-tool.mts']
const FENCED = 'src/server/kernel/oracle.ts'

const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

/** Repo with a readable kernel manifest; each `agents/<stream>` carries a worker commit + a clean autofix timings commit. */
function fixture(workerFiles: string[], siblingBranch = false) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-audit-landing-'))
  dirs.push(dir)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    writeFileSync(join(dir, file), body)
  }
  const commit = (files: string[], autofix: boolean) => {
    for (const f of files) write(f, autofix ? '{"tests/a.test.ts":100}\n' : 'work\n')
    git('add', '-A')
    const who = autofix ? AUTOFIX : ['-c', 'user.name=t', '-c', 'user.email=t@t']
    const msg = autofix ? 'style(autofix): refresh timings' : 'work'
    execFileSync('git', ['-C', dir, ...who, 'commit', '-q', '-m', msg])
  }
  git('init', '-q', '-b', 'main')
  write(TIMINGS, '{}\n')
  commit(['scripts/kernel-manifest.json'], false)
  write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: ['src/kernel.ts'] }))
  commit([], false)
  const base = git('rev-parse', 'HEAD')
  const branch = (stream: string, files: string[]) => {
    git('checkout', '-q', '-b', `agents/${stream}`, base)
    commit(files, false)
    commit([TIMINGS], true)
  }
  branch('fx', ['src/mine/a.ts', ...workerFiles])
  if (siblingBranch) branch('sib', ['src/sib/a.ts'])
  git('checkout', '-q', 'main')
  commit(['README.md'], false)
  return { dir, git, base }
}

const NODE = { id: 'fx', lease: ['src/mine/**'], job: { mode: 'implement', stream: 'fx' } }
const SIBLING = { id: 'sib', lease: ['src/sib/**'], job: { mode: 'implement', stream: 'sib' } }
const envNoState = () => {
  const env = { ...process.env }
  delete env.KOVO_STATE_DIR
  return env
}

/** Landing gate then the post-run audit over one real repo, sharing the DAG run's overrun ledger. */
async function landThenAudit(workerFiles: string[]) {
  const f = fixture(workerFiles)
  const plan = { repoRoot: f.dir, baseSha: f.base, jobs: [{ ...NODE.job, branch: 'agents/fx' }] }
  const lines: string[] = []
  const say = (l: string) => void lines.push(l)
  const env = envNoState()
  const overrun = lease.landingOverrun({ dag: [NODE, SIBLING] })
  let landed = false
  const row = { stream: 'fx', branch: 'agents/fx', exit: 0 }
  const planJob = { ...plan.jobs[0], lease: NODE.lease }
  const gated = await lease.landWithLeaseGate(row, planJob, plan, { say, env, overrun }, () => {
    f.git('merge', '-q', '--no-ff', '-m', 'merge-train: land agents/fx', 'agents/fx')
    landed = true
    return { ...row, merge: { exit: 0 } }
  })
  const audit = lease.auditNodeLease(NODE, plan, undefined, { overrun, say, env })
  return { gated, landed, audit, log: lines.join('\n'), f, plan, overrun, say, env }
}

describe('post-run lease audit honors the landing verdict', () => {
  it('soft-hint overrun + autofix timings commit: landed and the audit reports ok', async () => {
    const h = await landThenAudit(SOFT)
    assert.equal(h.landed, true, h.log)
    assert.equal(h.gated.exit, 0)
    assert.match(
      h.log,
      /ENQUEUE_AUTOFIX_REGEN_LEASE_ADMITTED job=fx files=scripts\/fast-test-timings\.json/,
    )
    assert.match(
      h.log,
      /SOFT_LEASE_WIDENED job=fx files=2 \(scripts\/other-tool\.mts,src\/other\/x\.ts\)/,
    )
    assert.equal(h.audit.ok, true, `${h.audit.note}\n${h.log}`)
    assert.equal(h.audit.note, null)
    assert.doesNotMatch(h.log, /DAG_LEASE_VIOLATION/)
  })

  it('a file the landing never admitted is still re-judged after landing', async () => {
    const h = await landThenAudit(SOFT)
    // A hand-made post-landing commit on the node's own branch (never gated) touches the kernel fence.
    h.f.git('checkout', '-q', 'agents/fx')
    mkdirSync(join(h.f.dir, 'src/server/kernel'), { recursive: true })
    writeFileSync(join(h.f.dir, FENCED), 'late\n')
    h.f.git('add', '-A')
    h.f.git('commit', '-q', '-m', 'late edit')
    h.f.git('checkout', '-q', 'main')
    const audit = lease.auditNodeLease(NODE, h.plan, undefined, h)
    assert.equal(audit.ok, false)
    assert.deepEqual(audit.outOfLease, [FENCED])
    assert.match(audit.note, /reason=kernel/)
  })

  it('kernel-fence file: refused at landing, and the audit fails the landed (hook-merged) branch too', async () => {
    const h = await landThenAudit([FENCED])
    assert.equal(h.landed, false, 'never landed by the gate')
    assert.equal(h.gated.exit, 1)
    assert.match(
      h.log,
      /DAG_LEASE_VIOLATION job=fx branch=agents\/fx \(preserved; not landed\) reason=kernel/,
    )
    assert.equal(h.audit.ok, false)
    // Landed out of band (hook merge): the audit still names the fence file.
    h.f.git('merge', '-q', '--no-ff', '-m', 'hook merge', 'agents/fx')
    const audit = lease.auditNodeLease(NODE, h.plan, undefined, h)
    assert.equal(audit.ok, false)
    assert.ok(audit.outOfLease.includes(FENCED), audit.note)
    assert.match(audit.note, /reason=kernel/)
  })
})

describe('DAG run: an admitted, landed node is a green row', () => {
  it('sibling lands first; soft-hint + autofix timings node lands and the DAG exits 0', async () => {
    const f = fixture(SOFT, true)
    const state = join(f.dir, '.state')
    const brief = join(f.dir, '..', `${f.dir.split('/').pop()}-brief.md`)
    const manifest = join(f.dir, '..', `${f.dir.split('/').pop()}-dag.json`)
    dirs.push(brief, manifest)
    writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
    const nodes = [
      { promptFile: brief, stream: 'sib', lease: ['src/sib/**'] },
      { promptFile: brief, stream: 'fx', lease: ['src/mine/**'], dependsOn: ['sib'] },
    ]
    writeFileSync(manifest, JSON.stringify(nodes))
    const enqueued: string[] = []
    const mergeTrain = {
      async enqueue(branch: string) {
        enqueued.push(branch)
        f.git('merge', '-q', '--no-ff', '-m', `land ${branch}`, branch)
        return { exit: 0, status: 'LANDED', line: `merge-train: MERGED ${branch}` }
      },
      remerge: async () => assert.fail('no re-merge expected'),
    }
    const runBatch = async (opts: { onJobDone: string; jobs: Array<{ name: string }> }) => {
      const ctx = JSON.parse(readFileSync(/--ctx '([^']+)'/.exec(opts.onJobDone)![1]!, 'utf8'))
      for (const j of opts.jobs) {
        const pending = ctx.jobs[j.name].deferMerge ? { mergePending: true } : {}
        const result = { schema: 'kovo.job-done/v1', stream: j.name, node: 'local', exit: 0 }
        const fields = { detail: null, out: null, merge: null, worktree: null, handoffPath: null }
        writeFileSync(
          join(ctx.resultsDir, `${j.name}.json`),
          JSON.stringify({ ...result, ...fields, ...pending }),
        )
      }
      const logPath = join(f.dir, 'job.log')
      return { jobs: opts.jobs.map(j => ({ name: j.name, exit: 0, logPath })) }
    }
    let err = ''
    const env = { ...process.env, KOVO_POOL_OFF: '1', CI: '' }
    const code = await kd.runKovoDispatch(['--dag', manifest, '--no-pre-enqueue-check'], {
      env: { ...env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
      cwd: f.dir,
      runBatch,
      mergeTrain,
      rebaseStream: () => ({ ok: true, conflict: false, note: 'rebased' }),
      stdout: { write: () => true },
      stderr: { write: (c: string) => ((err += c), true) },
    })
    assert.deepEqual(enqueued, ['agents/sib', 'agents/fx'], err)
    assert.match(
      err,
      /ENQUEUE_AUTOFIX_REGEN_LEASE_ADMITTED job=fx files=scripts\/fast-test-timings\.json/,
    )
    // One verdict, logged once: the audit never re-admits (or re-refuses) what the landing gate admitted.
    assert.equal(err.match(/SOFT_LEASE_WIDENED job=fx/g)?.length, 1, err)
    assert.doesNotMatch(err, /DAG_LEASE_VIOLATION/)
    assert.equal(code, 0, err)
  })
})
