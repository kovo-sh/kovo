/**
 * Real process: a merge-train registry row tool offloaded to a pool node (merge-train-manifest-conflict.mts
 * `runGeneratedJsonCheck` -> post-job-remote-offload.mts -> the real `pool-scheduler.mjs remote-exec` over PATH-shim
 * `ssh` / `scp` that run the "remote" side on this host) reads the caller's `KOVO_GATE_BASE_REF`, not the offload
 * snapshot the remote job script pins: a raised shrink-only baseline returns the check's real verdict (exit 1), a
 * clean twin passes, and the failing tool's stderr reaches the outcome detail. A base that does not resolve here
 * stays a fault (never a pass), and a generated-reset ledger line keeps every line of its reason.
 *
 * The same reset's shrink-only fence (ratchet-regen-fence.mts `fenceRatchetRegen`) on the bl-heuristic baseline: a
 * live-shim-pooled regen can lower a subdir total while raising one of its files, and the fence's per-key projection
 * lowers each key independently, so the subset is re-derived through the baseline codec: it passes the strict
 * integrity decode with every per-file and subdir count at or below base. A carried copy its codec rejects is a defect
 * (the reset discards it and regenerates from the base copy).
 *
 * The reset's seed (`seedShrinkOnlyCopy`, in-process): per count key base plus every member's delta over its own fork
 * point, never under the tightest committed value; members' new keys carried, prunes winning; a bl seed is re-derived
 * through the codec. The real-process reset over it: tests/merge-train-shrink-only-reset.test.ts and
 * tests/merge-train-shrink-only-seed-delta.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  type BlHeuristicBaseline,
  buildBlHeuristicBaseline,
  parseBlHeuristicBaseline,
} from '../scripts/lib/bl-audit-debt.mts'
import { formatBlHeuristicBaseline } from '../scripts/lib/bl-baseline-format.mts'
import { UNTRACKED_BL_DEBT } from '../scripts/lib/bl-debt-totals.mts'
import { formatGeneratedResetFailedLine } from '../scripts/lib/merge-train-generated-reset.mts'
import {
  fenceRatchetRegen,
  ratchetCopyDefect,
  ratchetRegenVerdictOverBaseTree,
  seedShrinkOnlyCopy,
} from '../scripts/lib/ratchet-regen-fence.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = 'kovo-test-a'
const lib = (rel: string) => pathToFileURL(join(ROOT, 'scripts/lib', rel)).href

function sandbox(t: TestContext, tipCount: number) {
  const dir = mkdtempSync(join(tmpdir(), 'row-tool-remote-base-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  // main: the baseline at 1. The "remote" clone holds main only; the branch commit rides the offload bundle.
  const local = join(dir, 'local')
  mkdirSync(local, { recursive: true })
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'baseline.json'), '{"n":1}\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  const mainSha = git(local, 'rev-parse', 'HEAD')
  const remote = join(dir, 'remote-repo')
  git(dir, 'clone', '-q', local, remote)
  git(local, 'checkout', '-qb', 'agents/feat')
  writeFileSync(join(local, 'a.txt'), 'feat\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'feat')
  // The regenerated (uncommitted) baseline the row's check judges: the offload snapshots the working tree.
  writeFileSync(join(local, 'baseline.json'), `{"n":${tipCount}}\n`)

  // The row check: the shared base ratchet (ratchet-base-compare.ts) over `baseline.json`.
  const check = join(dir, 'check.mts')
  writeFileSync(
    check,
    [
      `import { readFileSync } from 'node:fs'`,
      `const { enforceBaseRatchet } = await import(${JSON.stringify(lib('ratchet-base-compare.ts'))})`,
      `const r = enforceBaseRatchet({`,
      `  root: process.cwd(),`,
      `  baselineRel: 'baseline.json',`,
      `  candidate: JSON.parse(readFileSync('baseline.json', 'utf8')),`,
      `  parse: (text) => JSON.parse(text),`,
      `  compare: (b, c) => (c.n > b.n ? [\`n \${b.n} -> \${c.n}\`] : []),`,
      `})`,
      `if (r.messages.length) process.stderr.write(r.messages.join('\\n') + '\\n')`,
      `process.stdout.write('checked\\n')`,
      `process.exitCode = r.exitCode`,
    ].join('\n'),
  )

  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    ['#!/bin/sh', 'while [ "$1" != -- ]; do shift; done', 'shift 2', 'exec sh -c "$*"', ''].join(
      '\n',
    ),
  )
  const scp = join(bin, 'scp')
  writeFileSync(
    scp,
    [
      '#!/bin/sh',
      'while [ "$1" != -- ]; do shift; done',
      'shift',
      `exec cp "\${1#${NODE}:}" "\${2#${NODE}:}"`,
      '',
    ].join('\n'),
  )
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_STRICT_CACHE_FILE: join(dir, 'no-strict-seed'),
    KOVO_TSC_CACHE_FILE: join(dir, 'no-tsc-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: remote },
      ],
    }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [NODE]: IDLE_PROBE }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
    KOVO_MANIFEST_BL_CHECK_CMD: JSON.stringify([process.execPath, check]),
    KOVO_GATE_BASE_REF: 'main',
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_CONTRACT_BASE
  delete env.KOVO_MERGE_STREAM_BASE
  delete env.KOVO_POOL_OFF
  delete env.CI

  const driver = join(dir, 'driver.mts')
  writeFileSync(
    driver,
    [
      `const m = await import(${JSON.stringify(lib('merge-train-manifest-conflict.mts'))})`,
      `const row = m.generatedJsonRegenCommands(process.env).find(r => r.path === 'scripts/bl-heuristic-baseline.json')`,
      `const say = line => void process.stderr.write(line + '\\n')`,
      `const out = m.runGeneratedJsonCheck(row, ${JSON.stringify(local)}, process.env, say)`,
      `process.stdout.write(JSON.stringify(out) + '\\n')`,
    ].join('\n'),
  )
  const run = (over: NodeJS.ProcessEnv = {}) => {
    const r = spawnSync(process.execPath, [driver], {
      cwd: local,
      env: { ...env, ...over },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as {
      kind: string
      detail?: string
      exit?: { kind: string; code?: number }
    }
    return { out, stderr: r.stderr }
  }
  return { run, mainSha }
}

test('offloaded row check compares against the caller base, not the snapshot: a raised baseline is exit 1', t => {
  const { run, mainSha } = sandbox(t, 2)
  const { out, stderr } = run()
  assert.match(stderr, new RegExp(`POST_JOB_OFFLOAD host=${NODE} .*reason=local_disabled`))
  assert.equal(out.kind, 'failed', JSON.stringify(out))
  assert.deepEqual(out.exit, { kind: 'exited', code: 1 })
  // The tool's own stderr (not the transport's JSON or the attest line) names the cause.
  assert.match(out.detail ?? '', new RegExp(`stderr: baseline raised above ${mainSha}: n 1 -> 2`))
  assert.doesNotMatch(out.detail ?? '', /KOVO_ROW_TOOL_EXIT_/)
})

test('clean twin: the same offloaded check passes on an unraised baseline', t => {
  const { out } = sandbox(t, 1).run()
  assert.deepEqual(out, { kind: 'passed' })
})

test('a gate base that does not resolve here stays a setup fault on the remote: the tool never runs, never a pass', t => {
  const { out, stderr } = sandbox(t, 1).run({ KOVO_GATE_BASE_REF: 'no-such-base' })
  assert.match(stderr, new RegExp(`POST_JOB_OFFLOAD host=${NODE} .*reason=local_disabled`))
  assert.equal(out.kind, 'failed')
  assert.deepEqual(out.exit, { kind: 'exited', code: 75 })
  assert.match(
    out.detail ?? '',
    /gate base unresolved: KOVO_GATE_BASE_REF no-such-base does not resolve/,
  )
  assert.doesNotMatch(out.detail ?? '', /checked/)
})

test('generated-reset ledger line keeps every line of a reason (the stderr tail after the exit)', () => {
  const line = formatGeneratedResetFailedLine(
    'x.json',
    'no_verdict: x check: exited 2\nbase unreadable\n',
  )
  assert.equal(
    line,
    'GENERATED_RESET_FAILED path=x.json reason=no_verdict: x check: exited 2 | base unreadable',
  )
})

type Files = Record<string, { regexHits: number; wordlistSets: number }>

function baseline(files: Files): BlHeuristicBaseline {
  const zeroFree = (m: 'regexHits' | 'wordlistSets') =>
    Object.fromEntries(Object.entries(files).flatMap(([f, c]) => (c[m] ? [[f, c[m]]] : [])))
  const regexHits = zeroFree('regexHits')
  const wordlistSets = zeroFree('wordlistSets')
  const total = { regexHits: 0, wordlistSets: 0 }
  const subdirs: Record<string, { regexHits: number; wordlistSets: number }> = {}
  for (const [f, c] of Object.entries(files)) {
    const sub = (subdirs[f.split('/')[0]!] ??= { regexHits: 0, wordlistSets: 0 })
    sub.regexHits += c.regexHits
    sub.wordlistSets += c.wordlistSets
    total.regexHits += c.regexHits
    total.wordlistSets += c.wordlistSets
  }
  return {
    schema: 'kovo.bl-heuristic-baseline/v1',
    root: 'src',
    total,
    subdirs,
    files: { regexHits, wordlistSets },
    debt: UNTRACKED_BL_DEBT,
  }
}

function blTmpFile(t: TestContext, text: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'bl-reset-fence-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'bl-heuristic-baseline.json')
  writeFileSync(file, text)
  return file
}

/** Every per-file and subdir count of `b` is at or below `base`'s (absent = 0). */
function assertNoneAbove(b: BlHeuristicBaseline, base: BlHeuristicBaseline): void {
  for (const m of ['regexHits', 'wordlistSets'] as const) {
    for (const [f, n] of Object.entries(b.files[m]))
      assert.ok(n <= (base.files[m][f] ?? 0), `files.${m}.${f} ${n} > base`)
    for (const [s, c] of Object.entries(b.subdirs))
      assert.ok(c[m] <= (base.subdirs[s]?.[m] ?? 0), `subdirs.${s}.${m} ${c[m]} > base`)
    assert.ok(b.total[m] <= base.total[m], `total.${m} > base`)
  }
}

test('fenced subset of a pooled regen re-derives subdirs and passes integrity, none above base', t => {
  const base = baseline({
    'boundary/a.ts': { regexHits: 10, wordlistSets: 2 },
    'boundary/b.ts': { regexHits: 5, wordlistSets: 1 },
    'boundary/c.ts': { regexHits: 4, wordlistSets: 0 },
    'core/d.ts': { regexHits: 3, wordlistSets: 1 },
  })
  const baseText = formatBlHeuristicBaseline(base)
  // The pooled regen: boundary shrinks overall (19/3 -> 14/3) while b.ts rises and c.ts disappears.
  const out = baseline({
    'boundary/a.ts': { regexHits: 4, wordlistSets: 1 },
    'boundary/b.ts': { regexHits: 10, wordlistSets: 2 },
    'core/d.ts': { regexHits: 3, wordlistSets: 1 },
  })
  const file = blTmpFile(t, formatBlHeuristicBaseline(out))
  const v = fenceRatchetRegen(file, baseText, baseText, () => {
    parseBlHeuristicBaseline(readFileSync(file, 'utf8'), file) // throws on integrity mismatch
    return { kind: 'passed' } as const
  })
  assert.equal(v.kind, 'shrink-subset', JSON.stringify(v))
  const text = readFileSync(file, 'utf8')
  const kept = parseBlHeuristicBaseline(text, file)
  assertNoneAbove(kept, base)
  assert.deepEqual(kept.files.regexHits, { 'boundary/a.ts': 4, 'boundary/b.ts': 5, 'core/d.ts': 3 })
  assert.deepEqual(kept.subdirs.boundary, { regexHits: 9, wordlistSets: 2 })
  assert.deepEqual(kept.total, { regexHits: 12, wordlistSets: 3 })
  assert.equal(text, formatBlHeuristicBaseline(kept), 'written in the codec layout')
})

test('a carried copy that fails integrity is a defect; a consistent copy and a non-bl copy are not', () => {
  const ok = baseline({ 'boundary/a.ts': { regexHits: 2, wordlistSets: 1 } })
  assert.equal(ratchetCopyDefect(formatBlHeuristicBaseline(ok)), null)
  // Drift the committed (codec) JSON form, never the in-memory ADT.
  const drifted = {
    ...JSON.parse(formatBlHeuristicBaseline(ok)),
    subdirs: { boundary: { regexHits: 7, wordlistSets: 1 } },
  }
  assert.match(ratchetCopyDefect(JSON.stringify(drifted)) ?? '', /integrity mismatch/)
  assert.match(ratchetCopyDefect('{') ?? '', /not JSON/)
  assert.equal(ratchetCopyDefect('{"allowed":["x"]}\n'), null)
  // buildBlHeuristicBaseline is the generator's own builder: its output is never a defect.
  assert.equal(
    ratchetCopyDefect(formatBlHeuristicBaseline(buildBlHeuristicBaseline('src', []))),
    null,
  )
})

test('seed: per key base plus each member delta, never under the tightest; prunes win; stale forks ignored', () => {
  const base = JSON.stringify({
    counts: { a: 5, b: 5, c: 5, d: 5 },
    list: ['p', 'q'],
    name: 'base',
  })
  const members = [
    // m1 forked at base: lowers a, raises b (a move), removes c, adds e, adds list member r, renames.
    {
      label: 'm1',
      fork: base,
      head: JSON.stringify({
        counts: { a: 2, b: 7, d: 5, e: 1 },
        list: ['p', 'q', 'r'],
        name: 'x',
      }),
    },
    // m2 forked at an older main (d was 9, f existed, q absent): lowers d below base only.
    {
      label: 'm2',
      fork: JSON.stringify({ counts: { a: 5, b: 5, c: 5, d: 9, f: 1 }, list: ['p'] }),
      head: JSON.stringify({ counts: { a: 5, b: 5, c: 5, d: 4, f: 1 }, list: ['p'] }),
    },
    // m3 raises d to 6 (m2's committed 4 is tighter) and adds e at 3 (composed with m1's 1: the merged tree holds
    // both members' additions).
    {
      label: 'm3',
      fork: base,
      head: JSON.stringify({
        counts: { a: 5, b: 5, c: 5, d: 6, e: 3 },
        list: ['p', 'q'],
        name: 'base',
      }),
    },
  ]
  const seeded = JSON.parse(seedShrinkOnlyCopy(base, members, () => true))
  assert.deepEqual(seeded, {
    counts: { a: 2, b: 7, d: 4, e: 4 },
    list: ['p', 'q', 'r'],
    name: 'base',
  })
  // Admission refuses a new array member; nothing touched returns the base text verbatim.
  const refused = JSON.parse(seedShrinkOnlyCopy(base, members.slice(0, 1), () => false))
  assert.deepEqual(refused.list, ['p', 'q'])
  assert.equal(
    seedShrinkOnlyCopy(base, [{ label: 'm', fork: base, head: base }], () => true),
    base,
  )
})

/** A bl baseline over per-file `regexHits` (zero `wordlistSets`), in the codec layout. */
const blOf = (regexHits: Record<string, number>, zeroSubdirs: readonly string[] = []): string => {
  const b = baseline(
    Object.fromEntries(
      Object.entries(regexHits).map(([f, n]) => [f, { regexHits: n, wordlistSets: 0 }]),
    ),
  )
  const zero = Object.fromEntries(zeroSubdirs.map(s => [s, { regexHits: 0, wordlistSets: 0 }]))
  return formatBlHeuristicBaseline({ ...b, subdirs: { ...b.subdirs, ...zero } })
}

test('seed: a bl baseline re-derives subdirs and total from the seeded per-file counts', () => {
  const base = blOf({ 'app/w.ts': 3, 'core/x.ts': 5 })
  // Member 1's committed regen: a regex moved into a new core/y.ts, a new zero subdir, every subdir tighter.
  const head = blOf({ 'app/w.ts': 2, 'core/x.ts': 2, 'core/y.ts': 1 }, ['session'])
  const seeded = seedShrinkOnlyCopy(base, [{ label: 'm1', fork: base, head }], () => true)
  assert.equal(seeded, head)
  // A second member lowering app/w.ts further: subdirs and total follow the seeded files, not either copy.
  const m2 = blOf({ 'app/w.ts': 1, 'core/x.ts': 5 })
  const both = seedShrinkOnlyCopy(
    base,
    [
      { label: 'm1', fork: base, head },
      { label: 'm2', fork: base, head: m2 },
    ],
    () => true,
  )
  assert.equal(ratchetCopyDefect(both), null)
  const kept = parseBlHeuristicBaseline(both, 'seed')
  assert.deepEqual(kept.files.regexHits, { 'app/w.ts': 1, 'core/x.ts': 2, 'core/y.ts': 1 })
  assert.deepEqual(kept.subdirs, {
    app: { regexHits: 1, wordlistSets: 0 },
    core: { regexHits: 3, wordlistSets: 0 },
    session: { regexHits: 0, wordlistSets: 0 },
  })
  assert.deepEqual(kept.total, { regexHits: 4, wordlistSets: 0 })
})

test('seed: one member lowering a count never erases another member moving a hit into it (clean pair passes)', t => {
  // Base f1=5, f2=2 (subdir 7). m1 deletes 2 hits in f1 (f1=3); m2 moves one hit from f2 into f1 (f1=6, f2=1).
  const base = blOf({ 'app/f1.ts': 5, 'app/f2.ts': 2 })
  const m1 = blOf({ 'app/f1.ts': 3, 'app/f2.ts': 2 })
  const m2 = blOf({ 'app/f1.ts': 6, 'app/f2.ts': 1 })
  const seed = seedShrinkOnlyCopy(
    base,
    [
      { label: 'm1', fork: base, head: m1 },
      { label: 'm2', fork: base, head: m2 },
    ],
    () => true,
  )
  // The merged tree's scan: f1 = 5 - 2 + 1 = 4, f2 = 1, subdir 5 (no looser than base's 7).
  const merged = parseBlHeuristicBaseline(blOf({ 'app/f1.ts': 4, 'app/f2.ts': 1 }), 'merged')
  const seeded = parseBlHeuristicBaseline(seed, 'seed')
  assert.ok(
    seeded.files.regexHits['app/f1.ts']! >= 4,
    `seed f1 ${seeded.files.regexHits['app/f1.ts']} < merged 4`,
  )
  assert.ok(seeded.subdirs.app!.regexHits <= 7, 'seed never looser than base at the gate (subdir)')
  // The reset: the regen writes the merged scan; the fence judges it against the seed; the row check is the scan.
  const file = blTmpFile(t, formatBlHeuristicBaseline(merged))
  const v = fenceRatchetRegen(file, seed, seed, () => {
    const b = parseBlHeuristicBaseline(readFileSync(file, 'utf8'), file)
    return b.subdirs.app!.regexHits >= merged.subdirs.app!.regexHits
      ? ({ kind: 'passed' } as const)
      : ({ kind: 'failed', detail: 'subdir app above baseline' } as const)
  })
  assert.equal(v.kind, 'shrink-only', JSON.stringify(v))
  assert.deepEqual(parseBlHeuristicBaseline(readFileSync(file, 'utf8'), file).subdirs.app, {
    regexHits: 5,
    wordlistSets: 0,
  })
})

test('seed: two members moving hits into one key compose (base + every delta), never the lowest head', () => {
  const base = JSON.stringify({ counts: { f1: 5 } })
  const head = (n: number) => JSON.stringify({ counts: { f1: n } })
  const seeded = JSON.parse(
    seedShrinkOnlyCopy(
      base,
      [
        { label: 'm1', fork: base, head: head(6) },
        { label: 'm2', fork: base, head: head(6) },
      ],
      () => true,
    ),
  )
  assert.deepEqual(seeded, { counts: { f1: 7 } })
})

test('a branch deleting a train-owned generated JSON is blamed (exit 1, ledgered on it alone), never a batch infra fault', t => {
  const dir = mkdtempSync(join(tmpdir(), 'generated-reset-one-sided-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const gate = join(dir, 'gate')
  const env = {
    ...hermeticHostEnv(join(dir, 'host'), { KOVO_POOL_OFF: '1' }),
    KOVO_GATE_STATE_DIR: gate,
  }
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (msg: string) => (
    git('add', '-A'),
    git('commit', '-qm', msg),
    git('rev-parse', 'HEAD')
  )
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts/unwired-baseline.json'), '{}\n')
  writeFileSync(join(repo, 'other.txt'), 'a\n')
  const base = commit('base')
  git('checkout', '-qb', 'agents/ok')
  writeFileSync(join(repo, 'other.txt'), 'b\n')
  commit('unrelated edit')
  git('checkout', '-qb', 'agents/del', base)
  git('rm', '-q', 'scripts/unwired-baseline.json')
  commit('delete the train-owned baseline')
  git('checkout', '-q', '--detach', 'agents/ok') // the composed tip: agents/ok + agents/del, refs untouched
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/del', 'agents/del')
  const tip = git('rev-parse', 'HEAD')
  const reset = join(ROOT, 'scripts/lib/merge-train-generated-reset.mts')
  const args = ['--repo', repo, '--base', base, '--tip', tip, '--branch', 'agents/ok']
  const r = spawnSync(process.execPath, [reset, ...args, '--branch', 'agents/del'], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.match(
    r.stderr,
    /GENERATED_RESET_FAILED path=scripts\/unwired-baseline\.json reason=tracked only at base: agents\/del deletes it/,
  )
  const rows = readFileSync(join(gate, 'dispatch-rejections.jsonl'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as { streams: string[] })
  assert.deepEqual(
    rows.map(x => x.streams),
    [['agents/del']],
  )
})

test('ratchetRegenVerdictOverBaseTree: growth the base tree measures is carried, beyond it refuses, unmeasured fails closed', () => {
  const doc = (files: Record<string, number>) => `${JSON.stringify({ files })}\n`
  const committed = doc({ 'core/x.ts': 5 })
  const baseTree = doc({ 'core/x.ts': 5, 'core/k.ts': 1 })
  let measured = 0
  const measure = () => {
    measured++
    return { kind: 'measured', text: baseTree } as const
  }
  // shrink-only over the committed copy: the base tree is never measured
  const shrunk = ratchetRegenVerdictOverBaseTree(
    doc({ 'core/x.ts': 3 }),
    committed,
    committed,
    measure,
  )
  assert.deepEqual(shrunk, { kind: 'shrink-only' })
  assert.equal(measured, 0)
  // the base tree's own lagging hit: carried
  const carried = doc({ 'core/x.ts': 3, 'core/k.ts': 1 })
  assert.deepEqual(ratchetRegenVerdictOverBaseTree(carried, committed, committed, measure), {
    kind: 'shrink-only',
  })
  assert.equal(measured, 1)
  // raised past the base tree's measurement, or a key it lacks: the batch's growth
  const grown = ratchetRegenVerdictOverBaseTree(
    doc({ 'core/x.ts': 3, 'core/k.ts': 2, 'core/z.ts': 1 }),
    committed,
    committed,
    measure,
  )
  assert.deepEqual(grown, {
    kind: 'growth',
    growth: [
      'pre-regen: files core/k.ts 1 -> 2',
      'pre-regen: +files core/z.ts',
      'base: files core/k.ts 1 -> 2',
      'base: +files core/z.ts',
    ],
  })
  // no measurement: the strict verdict, its reason appended
  const strict = ratchetRegenVerdictOverBaseTree(carried, committed, committed, () => ({
    kind: 'unmeasured',
    reason: 'generator failed',
  }))
  assert.deepEqual(strict, {
    kind: 'growth',
    growth: [
      'pre-regen: +files core/k.ts',
      'base: +files core/k.ts',
      'base-tree: unmeasured (generator failed)',
    ],
  })
})
