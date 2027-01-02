/**
 * --dag `requires:` preflight (FIX-NO-COMMITS c): a node whose prerequisite file / export is missing on its resolved
 * `baseSha` fails at $0 with PREFLIGHT_MISSING_PREREQ (no worker launch); present prerequisites launch normally.
 * Hermetic: a throwaway git repo (real `git cat-file --batch`), stubbed plan / execute, zero LLM / network (<5s).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  checkRequiresAtBase,
  parseRequires,
  PREFLIGHT_MISSING_PREREQ,
  requiresRefusalResult,
  withRequiresPreflight,
} from '../scripts/lib/dispatch-requires-preflight.mts'
import { poolOpPorts } from '../scripts/lib/pool-op.mts'
import { answering } from './helpers/pool-op-reply.ts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const cli = await load('scripts/kovo-dispatch.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-requires-preflight-'))
  roots.push(d)
  return d
}

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  }).trim()

/** A repo whose HEAD commit holds `src/a.ts` (export `mySymbol`, `Box.width`); returns the commit sha. */
function baseRepo(): { repo: string; sha: string } {
  const repo = tmp()
  git(repo, 'init', '-q')
  mkdirSync(join(repo, 'src'))
  writeFileSync(
    join(repo, 'src/a.ts'),
    'export function mySymbol() {}\nexport interface Box { width: number }\n// export const ghost = 1\n',
  )
  git(repo, 'add', '.')
  git(repo, 'commit', '-qm', 'base')
  return { repo, sha: git(repo, 'rev-parse', 'HEAD') }
}

class UsageError extends Error {}

describe('checkRequiresAtBase: reads the exact baseSha, never the worktree', () => {
  it('passes when every file / export / member exists at the base', async () => {
    const { repo, sha } = baseRepo()
    const rules = parseRequires(
      [
        { kind: 'file', path: 'src/a.ts' },
        { kind: 'export', file: 'src/a.ts', name: 'mySymbol' },
        { kind: 'member', file: 'src/a.ts', container: 'Box', name: 'width' },
      ],
      'job',
      UsageError,
    )
    assert.deepEqual(await checkRequiresAtBase(rules, { repoRoot: repo, baseSha: sha }), {
      kind: 'ok',
    })
  })

  it('fails with the exact missing file and export (comments never count; worktree-only files are missing)', async () => {
    const { repo, sha } = baseRepo()
    writeFileSync(join(repo, 'src/uncommitted.ts'), 'export const later = 1\n')
    const rules = parseRequires(
      [
        { kind: 'file', path: 'src/uncommitted.ts' },
        { kind: 'export', file: 'src/a.ts', name: 'ghost' },
        { kind: 'file', path: 'src' },
      ],
      'job',
      UsageError,
    )
    const out = await checkRequiresAtBase(rules, { repoRoot: repo, baseSha: sha })
    assert.equal(out.kind, 'missing')
    assert.deepEqual(
      out.kind === 'missing' && out.failures.map(f => f.rule),
      ['file src/uncommitted.ts', 'export ghost in src/a.ts', 'file src'],
      'a directory is not a regular file',
    )
  })

  it('fails closed on an unreadable base', async () => {
    const { repo } = baseRepo()
    const rules = parseRequires([{ kind: 'file', path: 'src/a.ts' }], 'job', UsageError)
    const out = await checkRequiresAtBase(rules, { repoRoot: repo, baseSha: 'f'.repeat(40) })
    assert.equal(out.kind, 'unreadable')
  })

  it('rejects malformed requires at parse time', () => {
    assert.throws(() => parseRequires([], 'job', UsageError), /non-empty array/)
    assert.throws(
      () => parseRequires([{ kind: 'call_pattern', glob: 'x', callee: 'f' }], 'job', UsageError),
      /kind/,
    )
    assert.throws(() => parseRequires([{ kind: 'file', path: '../x' }], 'job', UsageError), /\.\./)
    assert.throws(
      () => parseRequires([{ kind: 'file', path: 'a\nb' }], 'job', UsageError),
      /control/,
    )
  })
})

describe('--dag manifest: requires is a job-node key', () => {
  it('parses onto the node and is refused on a cmd node', () => {
    const baseDir = tmp()
    const [node] = dag.parseDagManifest(
      [{ stream: 'x', promptFile: 'x.md', requires: [{ kind: 'file', path: 'src/a.ts' }] }],
      { baseDir, normalizeJob: cli.normalizeJob },
    )
    assert.deepEqual(node.requires, [{ kind: 'file', path: 'src/a.ts' }])
    assert.throws(
      () =>
        dag.parseDagManifest([{ id: 'c', cmd: 'true', requires: [{ kind: 'file', path: 'a' }] }], {
          baseDir,
          normalizeJob: cli.normalizeJob,
        }),
      /a cmd job takes only/,
    )
  })
})

describe('runDagDispatch: PREFLIGHT_MISSING_PREREQ fails the node before any launch', () => {
  it('launches the satisfied node, refuses the unsatisfied one at $0 and skips its dependent', async () => {
    const { repo, sha } = baseRepo()
    const nodes = dag.parseDagManifest(
      [
        {
          stream: 'ready',
          promptFile: 'r.md',
          requires: [{ kind: 'export', file: 'src/a.ts', name: 'mySymbol' }],
        },
        {
          stream: 'early',
          promptFile: 'e.md',
          requires: [{ kind: 'export', file: 'src/a.ts', name: 'notYet' }],
        },
        { stream: 'down', promptFile: 'd.md', dependsOn: ['early'] },
      ],
      { baseDir: tmp(), normalizeJob: cli.normalizeJob },
    )
    const executed: string[] = []
    let err = ''
    const code = await dag.runDagDispatch(
      { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: false },
      {
        planFor: (o: Rec) => ({
          repoRoot: repo,
          baseSha: sha,
          jobs: [{ branch: `agents/${o.jobs[0].stream}` }],
        }),
        executePlan: async (_p: Rec, o: Rec) => {
          const stream = o.jobs[0].stream
          executed.push(stream)
          return {
            exitCode: 0,
            rows: [{ stream, branch: `agents/${stream}`, exit: 0, detail: null }],
          }
        },
        leaseTouchedFiles: () => [],
        poolOk: () => true,
        env: {},
        stdout: { write: () => true },
        stderr: { write: (c: string) => ((err += c), true) },
        signalTarget: {},
      },
    )
    assert.deepEqual(
      executed,
      ['ready'],
      'the refused node and its dependent never launch a worker',
    )
    assert.notEqual(code, 0)
    assert.match(
      err,
      new RegExp(`${PREFLIGHT_MISSING_PREREQ} id=early base=${sha.slice(0, 12)} missing=1 `),
    )
    assert.match(err, /DELIVERABLE_MISSING export notYet in src\/a\.ts/)
    assert.doesNotMatch(err, /PREFLIGHT_MISSING_PREREQ id=ready/)
    assert.match(err, /DAG_SKIP id=down/)
  })
})

const PARKED = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'n1'] })
const RULE = { kind: 'export', file: 'src/a.ts', name: 'mySymbol' } as const

describe('a host without a parser asks the pool, and no answer is never the job at fault', () => {
  /** One guarded launch whose pool is busy for the first `busy` picks. */
  function guarded(t: TestContext, busy: number) {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const { repo, sha } = baseRepo()
    git(repo, 'branch', '-f', 'main')
    const env = { ...process.env, KOVO_COMPUTE_POOL: PARKED, KOVO_POOL_REMOTE: undefined }
    const free = answering({ kind: 'ok' })
    let picks = 0
    const scheduler: typeof free = (args, opts) =>
      args[0] === 'pick' && ++picks <= busy
        ? { status: 0, stdout: '{"action":"wait","reason":"pool_saturated"}', stderr: '' }
        : free(args, opts)
    const said: string[] = []
    const abort = new AbortController()
    const launch = withRequiresPreflight(
      { id: 'n', requires: [RULE] },
      async () => 'launched',
      line => said.push(line),
      abort.signal,
      { ...poolOpPorts(env), say: () => {}, scheduler },
    )
    return {
      run: () => launch({ repoRoot: repo, baseSha: sha }, {}),
      said,
      abort,
      picks: () => picks,
    }
  }

  it('asks a busy pool again until a node is free, then launches', async t => {
    const g = guarded(t, 3)
    let settled = false
    const run = g.run().finally(() => (settled = true))
    while (!settled) {
      await new Promise(setImmediate)
      t.mock.timers.tick(20_000)
    }
    assert.equal(await run, 'launched')
    assert.equal(g.picks(), 4)
    assert.equal(g.said.length, 3)
    assert.match(g.said[0]!, /PREFLIGHT_NO_VERDICT id=n .*cause=capacity .*pool_saturated/)
  })

  it('an abort of the run ends the wait', async t => {
    const g = guarded(t, Infinity)
    const run = assert.rejects(g.run(), { name: 'AbortError' })
    while (g.said.length === 0) await new Promise(setImmediate)
    g.abort.abort()
    await run
  })

  it('a pool that cannot answer ends the DAG node with the infrastructure exit, and launches nothing', async t => {
    const { repo, sha } = baseRepo()
    const before = process.env.KOVO_COMPUTE_POOL
    const remote = process.env.KOVO_POOL_REMOTE
    process.env.KOVO_COMPUTE_POOL = PARKED // the pool does not serve this throwaway repo
    delete process.env.KOVO_POOL_REMOTE
    t.after(() => {
      if (before === undefined) delete process.env.KOVO_COMPUTE_POOL
      else process.env.KOVO_COMPUTE_POOL = before
      if (remote !== undefined) process.env.KOVO_POOL_REMOTE = remote
    })
    const nodes = dag.parseDagManifest([{ stream: 'x', promptFile: 'x.md', requires: [RULE] }], {
      baseDir: tmp(),
      normalizeJob: cli.normalizeJob,
    })
    let err = ''
    await dag.runDagDispatch(
      { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: false },
      {
        planFor: () => ({ repoRoot: repo, baseSha: sha, jobs: [{ branch: 'agents/x' }] }),
        executePlan: () => assert.fail('nothing may launch'),
        leaseTouchedFiles: () => [],
        poolOk: () => true,
        env: {},
        stdout: { write: () => true },
        stderr: { write: (c: string) => ((err += c), true) },
        signalTarget: {},
      },
    )
    assert.match(err, /PREFLIGHT_NO_VERDICT id=x .*cause=fault .*does not serve/)
    assert.match(err, /DAG_DONE id=x exit=75/)
    assert.equal(requiresRefusalResult(new Error('other')), null)
  })
})
