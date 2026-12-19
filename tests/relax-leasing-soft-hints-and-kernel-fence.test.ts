// RELAX-LEASING (a) + OPTIMISTIC-GIT-CONCURRENCY: out-of-lease files (tests, baselines, src / scripts callers,
// parity pins, agent docs) are soft hints that land with SOFT_LEASE_WIDENED; only the kernel boundary stays hard;
// brief-vs-DAG lease lists union instead of aborting dispatch; shared soft-hint paths never even log an overlap hint.

import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  createDagLeaseLedger,
  isSoftHintPath,
  leaseOverlapIsDagExempt,
} from '../scripts/lib/dispatch-lease-overrun.mts'
import { injectLeaseSectionIntoPrompt } from '../scripts/lib/dispatch-lease-prompt-inject.mts'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const leaseLib = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-dag-lease.mjs')).href
)) as Rec

const tmp = mkdtempSync(join(tmpdir(), 'kovo-relax-leasing-test-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
let seq = 0

const LEASE = ['src/mine/**']
const SOFT = [
  'tests/foo.test.ts',
  'scripts/bl-heuristic-baseline.json',
  'scripts/fast-test-timings-seed.json',
  'src/server/other/caller.ts',
  'scripts/lib/caller.mts',
]
const FENCED = [
  'src/server/kernel/oracles/x.ts',
  'src/server/proof-kernel/y.ts',
  'tests/parity/corpus/r305-x.json',
  'tests/kernel-parity-pin.test.ts',
]

/** Temp repo: `main` with a kernel manifest; `agents/fx` commits `files` on top of an in-lease edit. */
function fixture(files: readonly string[]) {
  const dir = join(tmp, `r${seq++}`)
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  const manifest = { version: 1, files: ['src/server/kernel/oracles/x.ts'] }
  writeFileSync(join(dir, 'scripts', 'kernel-manifest.json'), JSON.stringify(manifest))
  for (const f of ['tests/foo.test.ts', 'tests/kernel-parity-pin.test.ts']) {
    mkdirSync(dirname(join(dir, f)), { recursive: true })
    writeFileSync(join(dir, f), '// base\n') // existing files: modified, never "added" companions
  }
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const baseSha = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/fx')
  for (const f of ['src/mine/a.ts', ...files]) {
    mkdirSync(dirname(join(dir, f)), { recursive: true })
    writeFileSync(join(dir, f), `// ${f}\n`)
  }
  git('add', '-A')
  git('commit', '-q', '-m', 'fx work')
  git('checkout', '-q', 'main')
  const stateDir = join(dir, '.state')
  mkdirSync(stateDir)
  return { dir, baseSha, stateDir }
}

/** The one landing gate for `agents/fx` beside sibling `sb` (whose lease globs every soft-hint path). */
async function land(files: readonly string[], planJob: Rec = {}) {
  const fx = fixture(files)
  const job = { stream: 'fx', branch: 'agents/fx', mode: 'implement', lease: LEASE, ...planJob }
  const sibling = ['src/sib/**', 'tests/**', 'scripts/*.json']
  const dag = [
    { id: 'fx', job, lease: LEASE },
    { id: 'sb', job: { stream: 'sb', mode: 'implement' }, lease: sibling },
  ]
  const plan = { repoRoot: fx.dir, baseSha: fx.baseSha, targetBranch: null, jobs: [job] }
  const overrun = leaseLib.landingOverrun({ dag }, createDagLeaseLedger())
  const lines: string[] = []
  const env = { ...process.env, KOVO_STATE_DIR: fx.stateDir }
  const gate = { say: (l: string) => lines.push(l), env, overrun }
  let landed = 0
  const row = { stream: 'fx', branch: 'agents/fx', exit: 0 }
  const r = await leaseLib.landWithLeaseGate(row, job, plan, gate, () => {
    landed++
    return { ...row, merge: { exit: 0 } }
  })
  return { r, landed, log: lines.join('\n') }
}

describe('soft area hints at the landing gate', () => {
  it('unleased tests / baselines / timings seed / non-kernel callers land as soft hints', async () => {
    const h = await land(SOFT)
    assert.equal(h.landed, 1, h.log)
    assert.equal(h.r.exit, 0)
    assert.match(h.log, /SOFT_LEASE_WIDENED job=fx files=\d+ \(/)
    assert.doesNotMatch(h.log, /DAG_LEASE_VIOLATION/)
    const admitted = [...h.log.matchAll(/files=(?:\d+ \(([^)]*)\)|(\S+))/g)]
      .flatMap(m => (m[1] ?? m[2] ?? '').split(','))
      .sort()
    assert.deepEqual(admitted, [...SOFT].sort(), h.log)
  })
})

describe('optimistic landing fences (OPTIMISTIC-GIT-CONCURRENCY)', () => {
  it('only a kernel-lane file fails closed; parity pins and agent docs widen the soft hint', async () => {
    const kernel = await land([FENCED[0]!])
    assert.equal(kernel.landed, 0, kernel.log)
    assert.equal(kernel.r.exit, 1)
    assert.match(
      kernel.log,
      /KERNEL_BOUNDARY_VIOLATION job=fx branch=agents\/fx reason=kernel_boundary/,
    )
    assert.match(kernel.log, /DAG_LEASE_VIOLATION job=fx .*reason=kernel_boundary/)
    for (const f of [...FENCED.slice(1), 'AGENTS.md', '.agents/rules/x.md']) {
      const h = await land([f])
      assert.equal(h.landed, 1, `${f}\n${h.log}`)
      assert.match(h.log, /SOFT_LEASE_WIDENED job=fx files=1 \(/, f)
    }
    const mixed = await land(['tests/foo.test.ts', FENCED[0]!])
    assert.equal(mixed.landed, 0, mixed.log)
    assert.doesNotMatch(mixed.log, /SOFT_LEASE_WIDENED/)
  })
})

describe('brief-vs-DAG lease lists union cleanly', () => {
  it('a divergent brief section is unioned, never a fatal drift', () => {
    const promptText = [
      '# Stream',
      '',
      '## Strictly Scoped File Lease',
      '- `scripts/lib/a.mts`',
      '- `tests/brief-only.test.ts`',
      '',
      '## Verification',
      '- run it',
      '',
    ].join('\n')
    const r = injectLeaseSectionIntoPrompt({
      promptText,
      lease: ['scripts/lib/a.mts', 'tests/dag-only.test.ts'],
      allowKernel: false,
    })
    assert.equal(r.kind, 'unioned')
    if (r.kind !== 'unioned') return
    assert.deepEqual(r.lease, [
      'scripts/lib/a.mts',
      'tests/brief-only.test.ts',
      'tests/dag-only.test.ts',
    ])
    assert.deepEqual(
      [r.dagOnly, r.briefOnly],
      [['tests/dag-only.test.ts'], ['tests/brief-only.test.ts']],
    )
    assert.match(r.promptText, /primary area \(soft ownership hints\)/)
    assert.match(
      r.promptText,
      /HARD FENCE: `src\/server\/kernel\/\*\*`, `src\/server\/proof-kernel\/\*\*`/,
    )
    assert.ok(r.promptText.indexOf('HARD FENCE') < r.promptText.indexOf('## Verification'))
  })
})

describe('DAG pre-launch overlap: soft-hint paths never serialize', () => {
  const job = (id: string, lease: string[]) => ({
    id,
    lease,
    dependsOn: [],
    job: { stream: id, mode: 'research' },
  })
  const assertDisjoint = (a: string[], b: string[]) =>
    leaseLib.orderConcurrentLeases([job('a', a), job('b', b)], Error, {
      repoRoot: tmp,
      say: () => {},
    })

  it('two parallel non-kernel jobs share tests / baselines / timings seed without serializing', () => {
    const shared = [
      'tests/shared.test.ts',
      'scripts/fast-test-timings-seed.json',
      'scripts/size-baseline.json',
    ]
    assert.doesNotThrow(() => assertDisjoint(['src/a/**', ...shared], ['src/b/**', ...shared]))
    assert.doesNotThrow(() => assertDisjoint(['tests/**'], ['tests/dispatch-*.test.ts']))
    for (const [x, y] of [
      ['tests/shared.test.ts', 'tests/**'],
      ['tests/sub/**', 'tests/sub/x.test.ts'],
    ] as const)
      assert.equal(leaseOverlapIsDagExempt(x, y), true, `${x} ~ ${y}`)
  })

  it('kernel-fence and same-file src/ overlaps are hints, serialized only by an exclusive side', () => {
    for (const [a, b] of [
      ['src/server/kernel/x.ts', 'src/server/kernel/**'],
      ['src/server/proof-kernel/**', 'src/server/proof-kernel/y.ts'],
      ['tests/parity/**', 'tests/parity/corpus/a.json'],
      ['tests/*.test.ts', 'tests/*.test.ts'],
      ['tests/p*/**', 'tests/p*/**'],
      ['src/server/core/a.ts', 'src/server/core/a.ts'],
    ] as const) {
      assert.equal(leaseOverlapIsDagExempt(a, b), false, `${a} ~ ${b}`)
      assert.equal(assertDisjoint([a], [b])[1].leaseWait, undefined, `${a} ~ ${b}`)
      const excl = leaseLib.orderConcurrentLeases(
        [job('a', [a]), { ...job('b', [b]), exclusive: true }],
        Error,
        { repoRoot: tmp, say: () => {} },
      )
      assert.deepEqual(excl[1].leaseWait, ['a'], `${a} ~ ${b}`)
    }
    // A kernel ratchet ledger is exempt only as merge-train-reconciled shared bookkeeping, never as a soft hint.
    assert.equal(isSoftHintPath('scripts/evidence-binding-baseline.json'), false)
    assert.equal(isSoftHintPath('scripts/clone-baseline.json'), true)
  })
})
