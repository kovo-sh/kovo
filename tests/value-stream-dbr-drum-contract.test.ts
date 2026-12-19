/**
 * TOC-SYSTEMS-V2: b — the value-stream DBR engine -> merge-train drum lane contract. Real processes only:
 * `value-stream-dbr.mts --write-drum` atomically writes `<gate state>/value-stream-drum.json` exactly as
 * `{ version: 1, activeDrum, updatedAt }` (mode 0600), which the real consumer (merge-train-drum.mts
 * `readActiveDrum`) reads back; kovo-dispatch keeps a DAG job's `"drum"` (and a single job's `--drum`) in the
 * `--dry-run --json` plan; the three entry scripts stay @coord-callable.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

import { isCoordCallableScript } from '../scripts/lib/coord-callable.mts'
import { readActiveDrum } from '../scripts/lib/merge-train-drum.mts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DBR = join(REPO, 'scripts', 'value-stream-dbr.mts')
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const FLYWHEEL = join(REPO, 'scripts', 'recall-feedback-flywheel.mts')
const scratch = realpathSync(mkdtempSync(join(tmpdir(), 'vs-drum-contract-')))
after(() => rmSync(scratch, { recursive: true, force: true }))

/** A fully measured funnel whose tightest bottleneck is agentic_discovery. */
const MEASURED = {
  fpCount: 0,
  mainRed: false,
  proofGtProvable: 55,
  proofGtTotal: 100,
  recoverableArmRejectShare: 0.15,
  agenticDiscoveredOfProvable: 0.18,
  agenticConfirmedOfDiscovered: 0.9,
  harnessCleanRunRate: 0.95,
  parityActivePassRate: 0.98,
  backlogItems: [],
}

function dbr(args: string[], gateDir: string) {
  const home = mkdtempSync(join(scratch, 'home-'))
  return spawnSync(process.execPath, [DBR, ...args], {
    encoding: 'utf8',
    env: { ...process.env, HOME: home, KOVO_STATE_DIR: '', KOVO_GATE_STATE_DIR: gateDir },
  })
}

function assertDrumDoc(path: string, activeDrum: string | null, before: number) {
  const doc = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  assert.deepEqual(Object.keys(doc).sort(), ['activeDrum', 'updatedAt', 'version'])
  assert.equal(doc.version, 1)
  assert.equal(doc.activeDrum, activeDrum)
  assert.equal(typeof doc.updatedAt, 'string')
  const at = Date.parse(doc.updatedAt as string)
  assert.equal(new Date(at).toISOString(), doc.updatedAt, 'ISO-8601')
  assert.ok(at >= before - 1000 && at <= Date.now() + 1000)
  assert.equal(statSync(path).mode & 0o777, 0o600)
}

describe('value-stream-dbr --write-drum (real process)', () => {
  test('a measured drum lands atomically where the merge train reads it', () => {
    const gate = join(scratch, 'gate-measured')
    const input = join(scratch, 'measured.json')
    writeFileSync(input, JSON.stringify(MEASURED))
    const before = Date.now()
    const r = dbr(['--input', input, '--json', '--write-drum'], gate)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).activeDrum, 'agentic_discovery')
    assertDrumDoc(join(gate, 'value-stream-drum.json'), 'agentic_discovery', before)
    assert.deepEqual(readdirSync(gate), ['value-stream-drum.json'], 'no tmp file left behind')
    assert.deepEqual(readActiveDrum({ KOVO_GATE_STATE_DIR: gate }), {
      kind: 'active',
      drumId: 'agentic_discovery',
    })
  })

  test('an unmeasured funnel publishes activeDrum null (no drum lane); --write-drum-file overrides the path', () => {
    const gate = join(scratch, 'gate-unmeasured')
    mkdirSync(gate)
    const before = Date.now()
    const out = join(gate, 'value-stream-drum.json')
    writeFileSync(out, '{"version":1,"activeDrum":"stale"}', { mode: 0o644 })
    const r = dbr(['--json', '--write-drum-file', out], join(scratch, 'unused-gate'))
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout).drumReason, { kind: 'unmeasured_funnel' })
    assertDrumDoc(out, null, before)
    assert.deepEqual(readActiveDrum({ KOVO_GATE_STATE_DIR: gate }), {
      kind: 'unavailable',
      reason: 'no_active_drum',
    })
  })

  test('usage and IO failures exit 2 / 1 without a drum file', () => {
    const gate = join(scratch, 'gate-usage')
    const both = dbr(['--write-drum', '--write-drum-file', join(gate, 'x.json')], gate)
    assert.equal(both.status, 2)
    assert.match(both.stderr, /mutually exclusive/)
    const blocker = join(scratch, 'not-a-dir')
    writeFileSync(blocker, '')
    const io = dbr(['--write-drum-file', join(blocker, 'drum.json')], gate)
    assert.equal(io.status, 1)
    assert.match(io.stderr, /value-stream-dbr: /)
  })
})

function dispatchRepo() {
  const root = mkdtempSync(join(scratch, 'dispatch-'))
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
  return { root, repo, brief }
}

const dispatch = (args: string[], cwd: string) =>
  spawnSync(process.execPath, [DISPATCH, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, KOVO_POOL_OFF: '1', CI: '' },
  })

describe('kovo-dispatch drum forwarding (real process)', () => {
  test('--dag --dry-run --json keeps a high job\'s "drum" (a DBR stage id)', () => {
    const { root, repo, brief } = dispatchRepo()
    const dag = join(root, 'dag.json')
    writeFileSync(
      dag,
      JSON.stringify([
        { stream: 'disc', promptFile: brief, mergePriority: 'high', drum: 'agentic_discovery' },
        { stream: 'plain', promptFile: brief },
      ]),
    )
    const r = dispatch(['--dag', dag, '--dry-run', '--json'], repo)
    assert.equal(r.status, 0, r.stderr)
    const jobs = JSON.parse(r.stdout).jobs as Array<{ stream: string; drum?: string }>
    assert.deepEqual(Object.fromEntries(jobs.map(j => [j.stream, j.drum])), {
      disc: 'agentic_discovery',
      plain: undefined,
    })
    const mixed = dispatch(['--dag', dag, '--drum', 'agentic_discovery', '--dry-run'], repo)
    assert.equal(mixed.status, 2)
    assert.match(mixed.stderr, /--dag cannot be combined with --drum/)
  })

  test('single job --drum needs a high merge lane; omitted --drum plans no drum', () => {
    const { repo, brief } = dispatchRepo()
    const base = ['--stream', 'fx', '--prompt-file', brief, '--dry-run', '--json']
    const high = dispatch([...base, '--merge-priority', 'high', '--drum', 'proof_gt_ceiling'], repo)
    assert.equal(high.status, 0, high.stderr)
    assert.equal(JSON.parse(high.stdout).jobs[0].drum, 'proof_gt_ceiling')
    const viaPriority = dispatch([...base, '--priority', 'high', '--drum=proof_gt_ceiling'], repo)
    assert.equal(viaPriority.status, 0, viaPriority.stderr)
    assert.equal(JSON.parse(viaPriority.stdout).jobs[0].drum, 'proof_gt_ceiling')
    const none = dispatch([...base, '--merge-priority', 'high'], repo)
    assert.equal(none.status, 0, none.stderr)
    assert.equal(JSON.parse(none.stdout).jobs[0].drum, undefined)
    const normal = dispatch([...base, '--drum', 'proof_gt_ceiling'], repo)
    assert.equal(normal.status, 2)
    assert.match(
      normal.stderr,
      /fx drum: merge-train enqueue --drum proof_gt_ceiling needs priority high/,
    )
  })

  test('a DAG drum is checked against the lane the ticket is enqueued in (CLI --merge-priority applied)', () => {
    const { root, repo, brief } = dispatchRepo()
    const dag = join(root, 'dag.json')
    const write = (job: Record<string, unknown>) =>
      writeFileSync(
        dag,
        JSON.stringify([{ stream: 'gt', promptFile: brief, drum: 'proof_gt_ceiling', ...job }]),
      )
    write({ priority: 'high' }) // the job record says high, but --merge-priority normal is the enqueued lane
    const demoted = dispatch(['--dag', dag, '--merge-priority', 'normal', '--dry-run'], repo)
    assert.equal(demoted.status, 2, demoted.stderr)
    assert.match(
      demoted.stderr,
      /gt drum: merge-train enqueue --drum proof_gt_ceiling needs priority high \(got 'normal'\)/,
    )
    write({}) // no lane on the job: the CLI override makes its ticket high
    const promoted = dispatch(
      ['--dag', dag, '--merge-priority', 'high', '--dry-run', '--json'],
      repo,
    )
    assert.equal(promoted.status, 0, promoted.stderr)
    const [job] = JSON.parse(promoted.stdout).jobs as Array<{
      drum?: string
      mergePriority?: string
    }>
    assert.deepEqual([job.drum, job.mergePriority], ['proof_gt_ceiling', 'high'])
    write({ mergePriority: 'high' }) // the job's own mergePriority outranks the CLI override, as on enqueue
    const own = dispatch(['--dag', dag, '--merge-priority', 'normal', '--dry-run', '--json'], repo)
    assert.equal(own.status, 0, own.stderr)
    assert.equal(JSON.parse(own.stdout).jobs[0].mergePriority, 'high')
  })
})

describe('flywheel scoreboard -> value-stream-dbr (real writer output)', () => {
  test("the reader decodes recall-feedback-flywheel's real board: replay FP measured, no invented stage rates", () => {
    const home = mkdtempSync(join(scratch, 'flywheel-home-'))
    const cache = join(home, '.cache', 'kovo')
    mkdirSync(join(cache, 'verify-results'), { recursive: true })
    mkdirSync(join(cache, 'proof-gt-cassettes'))
    writeFileSync(join(cache, 'verify-results', 'r1.json'), JSON.stringify({ id: 'r1', fp: 0 }))
    writeFileSync(join(cache, 'proof-gt-cassettes', 'latest.jsonl.gz'), gzipSync(''))
    const env = {
      ...process.env,
      HOME: home,
      KOVO_STATE_DIR: '',
      KOVO_GATE_STATE_DIR: join(home, 'gate'),
    }
    const writer = spawnSync(process.execPath, [FLYWHEEL, '--once'], { encoding: 'utf8', env })
    assert.equal(writer.status, 0, writer.stderr)
    const board = join(cache, 'flywheel-scoreboard.json')
    const read = () => spawnSync(process.execPath, [DBR, '--json'], { encoding: 'utf8', env })
    const r = read()
    assert.equal(r.status, 0, r.stderr)
    const rows = JSON.parse(r.stdout).stageLeverage as Array<{
      stage: string
      rate: Record<string, unknown>
    }>
    const rate = (stage: string) => rows.find(row => row.stage === stage)?.rate
    assert.deepEqual(rate('soundness_ci'), {
      kind: 'measured',
      value: 1,
      source: 'flywheel-scoreboard.json replay+main-red.lock',
    })
    assert.deepEqual(rate('harness_resilience'), {
      kind: 'unmeasured',
      source: 'flywheel-scoreboard.json (no stage rates)',
    })
    writeFileSync(
      board,
      JSON.stringify({ ...JSON.parse(readFileSync(board, 'utf8')), schema: 'other/v9' }),
    )
    const wrong = read()
    assert.equal(wrong.status, 1)
    assert.match(wrong.stderr, /schema must be kovo\.flywheel-scoreboard\/v1/)
  })
})

test('the DBR, dispatch and merge-stream entry points stay @coord-callable', () => {
  for (const script of [
    'scripts/value-stream-dbr.mts',
    'scripts/kovo-dispatch.mjs',
    'scripts/merge-stream.sh',
  ])
    assert.equal(isCoordCallableScript(script, REPO).ok, true, script)
})
