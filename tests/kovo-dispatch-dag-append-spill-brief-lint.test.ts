/**
 * QA bug hunt 804c16c7d (p2): a remote codex job carries an Opus-medium headroom spill (codex-headroom-spill), so its
 * brief can run on the Claude backend. The direct dispatch path lints for every model the job may run as
 * (kovo-dispatch `dispatchRunModels`, ec64201cb549), but `--append` (kovo-dispatch-dag-inbox `runDagAppend`, and the
 * runner's `ingestOne` never re-lints) and `--validate` (kovo-dispatch-preflight) linted only for the job's own
 * model, so a spilling codex brief skipped the claudeOnly rules. Both now lint through `dispatchRunModels`.
 * Real-process: spawns scripts/kovo-dispatch.mjs `--append ... --dry-run` against a live run descriptor and
 * `--validate`, each against an env compute-pool registry.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import { openDagRun } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
type Fn = (...a: any[]) => any
const lib = (rel: string) => new URL(`../scripts/${rel}`, import.meta.url).href
const { normalizeJob } = (await import(lib('kovo-dispatch.mjs'))) as Record<string, Fn>
const { KovoDispatchUsageError } = (await import(lib('lib/kovo-dispatch-results.mjs'))) as {
  KovoDispatchUsageError: new (message: string) => Error
}

const ROOT = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-append-spill-lint-')))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}

/** Trips only the Claude-backend `real-advisory-id` rule (claudeOnly); codex-backend lint passes it. */
const CLAUDE_ONLY_BRIEF = 'Rename the fixture CVE-2024-12345 in the pool node uptime script.\n'
const RULE = 'real-advisory-id'
/** Unattested control plane, attested remote, plus a non-reserved remote: the codex job carries a spill. */
const SPILL_POOL = [
  { name: 'local', codexAttested: false },
  { name: 'omarchy', codexAttested: true },
  { name: 'kw-1' },
]
/** Same, minus the non-reserved remote: nowhere to spill. */
const NO_SPILL_POOL = SPILL_POOL.slice(0, 2)

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  })

function fixture() {
  const root = fresh('fx')
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, CLAUDE_ONLY_BRIEF)
  const state = join(root, 'state')
  const env = { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, HOME: root }
  return { repo, brief, env }
}
type Fx = ReturnType<typeof fixture>

async function dispatch(t: TestContext, fx: Fx, nodes: unknown[], args: string[]) {
  const env = {
    ...process.env,
    ...fx.env,
    KOVO_POOL_OFF: '',
    CI: '',
    KOVO_COMPUTE_POOL: JSON.stringify(nodes),
  }
  return spawnAsync(t, process.execPath, [KOVO_DISPATCH, ...args], {
    cwd: fx.repo,
    env,
    signal: t.signal,
  })
}

/** A live `--dag` run descriptor owned by this (alive) test process, accepting appends. */
function liveRun(fx: Fx): string {
  const opts = {
    env: fx.env,
    repo: fx.repo,
    baseRef: 'main',
    waveTitle: 'spill-lint',
    appendWindowSec: 1800,
    normalizeJob,
    UsageError: KovoDispatchUsageError,
    say: () => {},
  }
  return openDagRun(opts).runId
}

const job = (fx: Fx, model = 'sol') => [
  '--stream',
  'cx',
  '--prompt-file',
  fx.brief,
  '--model',
  model,
  '--mode',
  'research',
]

describe('--append: the brief is linted for the model that actually runs', () => {
  it('a codex job with an Opus spill variant gets the Claude-backend rules (exit 2)', async t => {
    const fx = fixture()
    const runId = liveRun(fx)
    const r = await dispatch(t, fx, SPILL_POOL, ['--append', runId, ...job(fx), '--dry-run'])
    assert.equal(r.status, 2, r.stdout + r.stderr)
    assert.match(r.stderr, new RegExp(RULE))
    assert.match(r.stderr, /brief lint failed for cx/)
  })

  it('no spill node: the job only ever runs as codex, so the claudeOnly rules stay off', async t => {
    const fx = fixture()
    const runId = liveRun(fx)
    const r = await dispatch(t, fx, NO_SPILL_POOL, ['--append', runId, ...job(fx), '--dry-run'])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, new RegExp(`APPEND_DRY_RUN run_id=${runId} jobs=cx`))
  })

  it('a Claude job keeps the Claude-backend rules regardless of the pool', async t => {
    const fx = fixture()
    const runId = liveRun(fx)
    const args = ['--append', runId, ...job(fx, 'opus'), '--dry-run']
    const r = await dispatch(t, fx, NO_SPILL_POOL, args)
    assert.equal(r.status, 2)
    assert.match(r.stderr, new RegExp(RULE))
  })
})

describe('--validate: the preflight lints for the model that actually runs', () => {
  const validate = async (t: TestContext, nodes: unknown[]) => {
    const fx = fixture()
    const r = await dispatch(t, fx, nodes, [...job(fx), '--out', 'o.md', '--validate'])
    const result = JSON.parse(r.stdout) as {
      ok: boolean
      errors?: { code: string; message: string }[]
    }
    return { code: r.status, result, stderr: r.stderr }
  }

  it('a codex job with an Opus spill variant fails BRIEF_LINT_FAIL', async t => {
    const r = await validate(t, SPILL_POOL)
    assert.equal(r.result.ok, false, r.stderr)
    const lint = (r.result.errors ?? []).filter(e => e.code === 'BRIEF_LINT_FAIL')
    assert.ok(
      lint.some(e => e.message.includes(`[${RULE}]`)),
      JSON.stringify(r.result),
    )
    assert.equal(r.code, 2)
  })

  it('no spill node: the preflight passes the codex-only brief', async t => {
    const r = await validate(t, NO_SPILL_POOL)
    assert.equal(r.result.ok, true, JSON.stringify(r.result))
    assert.equal(r.code, 0, r.stderr)
  })
})
