/**
 * action-pack-to-dag (`FLEET-LEVERAGE-AUTOMATIONS: d`): strict `kovo.action-pack/v1` schema, deterministic
 * partition into non-kernel / kernel / lease-blocked lanes, sibling-overlap `dependsOn` serialization, typo
 * basename detection, and the real CLI end to end against a temp git repo + temp KOVO_STATE_DIR live DAG run.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseActionPack } from '../scripts/lib/action-pack-schema.mts'

type Fn = (...a: any[]) => any
const mod = (await import(
  new URL('../scripts/action-pack-to-dag.mjs', import.meta.url).href
)) as Record<string, any>
const partitionActionPack = mod.partitionActionPack as Fn
const compileActionPack = mod.compileActionPack as Fn
const BRIEF_MAX_BYTES = mod.BRIEF_MAX_BYTES as number

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'action-pack-to-dag.mjs',
)
const REPO_FILES = ['src/a.ts', 'src/b.ts', 'src/c.ts', 'src/server/kernel/k.ts', 'docs/readme.md']

const item = (id: string, files: string[], extra: Record<string, unknown> = {}) => ({
  id,
  stream: `s-${id}`,
  priority: 'p1',
  kernel: false,
  files,
  title: `Fix ${id}`,
  why: `Because ${id} matters`,
  goal: `Make ${id} correct`,
  verification: `node --test tests/${id}.test.ts`,
  ...extra,
})
const pack = (items: unknown[]) => ({
  schemaVersion: 'kovo.action-pack/v1',
  waveId: 'wave-7',
  requesterRoom: 'judge-room',
  items,
})
const ids = (entries: { item: { id: string } }[]) => entries.map(e => e.item.id)

describe('ActionPackV1 schema', () => {
  it('accepts a valid pack and rejects strict-schema violations', () => {
    const ok = parseActionPack(pack([item('a', ['src/a.ts'], { fpPin: 'pin' })]))
    assert.equal(ok.items[0].fpPin, 'pin')
    const bad: [unknown, RegExp][] = [
      [{ ...pack([item('a', ['src/a.ts'])]), extra: 1 }, /Unrecognized key/i],
      [pack([item('a', ['src/a.ts'], { kernel: true })]), /items\.0\.fpPin/],
      [pack([item('a', ['src/a.ts']), item('a', ['src/b.ts'])]), /items\.1\.id: duplicate id/],
      [pack([item('a', ['src/*.ts'])]), /concrete repo-relative/],
      [pack([item('a', ['../x.ts'])]), /concrete repo-relative/],
      [pack([item('a', ['src/a.ts'], { priority: 'p9' })]), /items\.0\.priority/],
      [{ ...pack([item('a', ['src/a.ts'])]), schemaVersion: 'v0' }, /schemaVersion/],
      [pack([]), /items/],
    ]
    for (const [raw, re] of bad) assert.throws(() => parseActionPack(raw), re)
  })
})

describe('partitionActionPack', () => {
  it('splits clean non-kernel, kernel and lease-blocked items naming the conflicting branch', () => {
    const r = partitionActionPack({
      pack: pack([
        item('n1', ['src/a.ts']),
        item('k1', ['src/server/kernel/k.ts'], { kernel: true, fpPin: 'clean twin rejects' }),
        item('b1', ['src/b.ts']),
        item('b2', ['docs/readme.md']),
      ]),
      activeLeases: [
        { branch: 'agents/busy', stream: 'busy', lease: ['src/b*.ts'] },
        { branch: 'agents/s-b2', stream: 's-b2', lease: ['other/**'] },
      ],
      repoFiles: REPO_FILES,
    })
    assert.deepEqual(ids(r.readyNonKernel), ['n1'])
    assert.deepEqual(ids(r.readyKernel), ['k1'])
    assert.deepEqual(ids(r.blocked), ['b1', 'b2'])
    assert.deepEqual(r.blocked[0].waitForMergedBranch, ['agents/busy'])
    assert.deepEqual(r.blocked[0].conflicts[0].files, ['src/b.ts'])
    assert.deepEqual(r.blocked[1].waitForMergedBranch, ['agents/s-b2']) // same stream already running
    assert.deepEqual(r.typos, [])
  })

  it('serializes same-lane overlaps with dependsOn and blocks cross-lane overlaps, in priority order', () => {
    const r = partitionActionPack({
      pack: pack([
        item('late', ['src/a.ts', 'src/c.ts'], { priority: 'p2' }),
        item('first', ['src/a.ts'], { priority: 'p0' }),
        item('solo', ['src/b.ts']),
        item('kx', ['src/c.ts'], { kernel: true, fpPin: 'pin', priority: 'p3' }),
      ]),
      activeLeases: [],
      repoFiles: REPO_FILES,
    })
    assert.deepEqual(r.order, ['first', 'solo', 'late', 'kx'])
    assert.deepEqual(
      r.readyNonKernel.map((e: any) => [e.item.id, e.dependsOn]),
      [
        ['first', []],
        ['solo', []],
        ['late', ['first']],
      ],
    )
    assert.deepEqual(r.readyKernel, [])
    assert.equal(r.blocked[0].item.id, 'kx')
    assert.deepEqual(r.blocked[0].conflicts, [
      {
        source: 'pack-sibling',
        branch: 'agents/s-late',
        stream: 's-late',
        runId: null,
        files: ['src/c.ts'],
      },
    ])
  })

  it('flags a missing path with a unique basename match as a typo; others are new files', () => {
    const r = partitionActionPack({
      pack: pack([item('t', ['src/server/a.ts', 'src/new.ts', 'lib/index.ts'])]),
      activeLeases: [],
      repoFiles: [...REPO_FILES, 'x/index.ts', 'y/index.ts'],
    })
    assert.deepEqual(r.typos, [{ itemId: 't', file: 'src/server/a.ts', suggestion: 'src/a.ts' }])
    assert.deepEqual(
      r.newFiles.map((n: any) => n.file),
      ['src/new.ts', 'lib/index.ts'],
    )
    assert.match(compileActionPack(r).errors[0], /did you mean src\/a\.ts/)
  })

  it('fails closed on oversized or lint-failing briefs', () => {
    const big = partitionActionPack({
      pack: pack([item('big', ['src/a.ts'], { goal: 'x'.repeat(BRIEF_MAX_BYTES) })]),
      activeLeases: [],
      repoFiles: REPO_FILES,
    })
    assert.match(
      compileActionPack(big).errors.join('\n'),
      /big: brief is \d+ bytes > BRIEF_MAX_BYTES/,
    )
    const linty = partitionActionPack({
      pack: pack([item('w', ['src/a.ts'], { goal: 'run the script against the victim tenant' })]),
      activeLeases: [],
      repoFiles: REPO_FILES,
    })
    assert.match(compileActionPack(linty).errors.join('\n'), /BRIEF_LINT_FAIL stream=s-w/)
  })
})

describe('action-pack-to-dag CLI (real process)', () => {
  const root = mkdtempSync(join(tmpdir(), 'action-pack-'))
  after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  for (const f of REPO_FILES) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), '//\n')
  }
  execFileSync('git', ['init', '-q', repo])
  execFileSync('git', ['add', '.'], { cwd: repo })
  const runDir = join(state, 'dag-runs', 'run-1')
  mkdirSync(runDir, { recursive: true })
  writeFileSync(
    join(runDir, 'meta.json'),
    JSON.stringify({
      version: 1,
      runId: 'run-1',
      pid: process.pid,
      startTs: Date.now(),
      repo: realpathSync(repo),
      ownerRoom: null,
      baseRef: 'main',
      waveTitle: 'live',
      appendDeadlineTs: null,
      closed: false,
      closedTs: null,
      nodes: [{ id: 'busy', stream: 'busy', status: 'active', lease: ['src/b.ts'], dependsOn: [] }],
    }),
  )
  const run = (args: string[]) =>
    spawnSync(process.execPath, [SCRIPT, ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, KOVO_STATE_DIR: state },
    })
  const writePack = (name: string, items: unknown[]) => {
    writeFileSync(join(root, name), JSON.stringify(pack(items)))
    return join(root, name)
  }

  it('writes briefs + DAGs + blocked.json from live leases and prints the register command', () => {
    const p = writePack('ok.json', [
      item('n1', ['src/a.ts']),
      item('n2', ['src/a.ts', 'src/new.ts']),
      item('k1', ['src/server/kernel/k.ts'], { kernel: true, fpPin: 'clean twin rejects' }),
      item('b1', ['src/b.ts']),
    ])
    const r = run([p, '--out', 'out/w7'])
    assert.equal(r.status, 0, r.stderr)
    const out = join(repo, 'out', 'w7')
    const nk = JSON.parse(readFileSync(join(out, 'nonkernel.dag.json'), 'utf8'))
    assert.deepEqual(
      nk.jobs.map((j: any) => [j.id, j.dependsOn, j.promptFile]),
      [
        ['n1', [], 'briefs/n1.md'],
        ['n2', ['n1'], 'briefs/n2.md'],
      ],
    )
    const k = JSON.parse(readFileSync(join(out, 'kernel.dag.json'), 'utf8'))
    assert.deepEqual(k.jobs[0], {
      id: 'k1',
      stream: 's-k1',
      promptFile: 'briefs/k1.md',
      lease: ['src/server/kernel/k.ts'],
      dependsOn: [],
      title: 'Fix k1',
      why: 'Because k1 matters',
      kernelReview: true,
      allowKernel: true,
    })
    const blocked = JSON.parse(readFileSync(join(out, 'blocked.json'), 'utf8'))
    assert.equal(blocked.blocked[0].id, 'b1')
    assert.deepEqual(blocked.blocked[0].waitForMergedBranch, ['agents/busy'])
    assert.equal(blocked.blocked[0].conflicts[0].runId, 'run-1')
    for (const id of ['n1', 'n2', 'k1', 'b1']) {
      const brief = readFileSync(join(out, 'briefs', `${id}.md`))
      assert.ok(brief.length <= BRIEF_MAX_BYTES)
    }
    assert.match(
      readFileSync(join(out, 'briefs', 'k1.md'), 'utf8'),
      /## Rejecting FP pin\nclean twin rejects/,
    )
    assert.match(r.stdout, /new file: n2 -> src\/new\.ts/)
    assert.match(r.stdout, /blocked: b1 waitForMergedBranch agents\/busy/)
    assert.match(
      r.stdout,
      /dispatch: node scripts\/kovo-dispatch\.mjs --dag out\/w7\/kernel\.dag\.json/,
    )
    assert.match(
      r.stdout,
      /register: node scripts\/wave-ledger\.mjs register --wave wave-7 --room judge-room --dag out\/w7\/nonkernel\.dag\.json/,
    )
  })

  it('exits 1 on a typo and writes nothing', () => {
    const r = run([writePack('typo.json', [item('t', ['src/server/a.ts'])]), '--out', 'out/typo'])
    assert.equal(r.status, 1)
    assert.match(r.stderr, /t: unknown file src\/server\/a\.ts \(did you mean src\/a\.ts\?\)/)
    assert.equal(existsSync(join(repo, 'out', 'typo')), false)
  })

  it('--register-wave fails closed without wave-ledger.mjs and runs it when present', () => {
    const p = writePack('reg.json', [item('r1', ['src/c.ts'])])
    const missing = run([p, '--out', 'out/reg', '--register-wave'])
    assert.equal(missing.status, 1)
    assert.match(missing.stderr, /wave-ledger\.mjs not found .* wave NOT registered/)
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    const stub =
      "import { writeFileSync } from 'node:fs'\nwriteFileSync('reg.argv', JSON.stringify(process.argv.slice(2)))\n"
    writeFileSync(join(repo, 'scripts', 'wave-ledger.mjs'), stub)
    const ok = run([p, '--out', 'out/reg', '--register-wave'])
    assert.equal(ok.status, 0, ok.stderr)
    const argv = JSON.parse(readFileSync(join(repo, 'reg.argv'), 'utf8'))
    assert.deepEqual(argv.slice(0, 5), ['register', '--wave', 'wave-7', '--room', 'judge-room'])
  })

  it('exits 2 on usage errors', () => {
    assert.equal(run(['--out', 'x']).status, 2)
    assert.equal(run([join(root, 'nope.json'), '--out', 'x']).status, 2)
  })
})
