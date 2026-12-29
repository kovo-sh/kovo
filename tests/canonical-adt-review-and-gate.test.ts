/**
 * Canonical type-safety review + gate: seam rules R6/R8 name the silent default-scope, `StateUniverse`-blind and
 * duplicated reject-code shapes on both surfaces (no R9, P0 bar intact), and the real `scripts/bug-hunt-gate.mjs` CLI
 * emits the `$0` `adtDebtHotspots` on RUN_FULL only. That CLI and `scripts/shift-left-gate.mts` name kernel code only
 * where it changed: no standing kernel lens, hotspot or sibling sweep.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { rankClusters, scanRepo } from '../scripts/check-adt-primitive-debt.mts'
import { SEAM_CONTRACT_PREAMBLE } from '../scripts/lib/kovo-dispatch-velocity.mjs'
import {
  REJECT_CODE_REGISTRY_PATH,
  SEAM_RULES_CONTRACT,
  SEAM_RULE_IDS,
  SEAM_SEVERITY_CONTRACT_TEXT,
  renderSeamReviewerRules,
  renderSeamWorkerRules,
  seamFindingSeverity,
} from '../scripts/lib/seam-rules-contract.mts'
// @ts-expect-error untyped script module
import { buildPrompt } from '../scripts/opus-diff-review.mjs'
import type * as RejectLattice from '../src/server/verify/leads/reject-lattice.ts'
import { REFUTED_KERNEL_REJECT_CODES } from '../src/server/verify/leads/refuted-reject-codes.ts'

const ROOT = resolve(import.meta.dirname, '..')
const unwrap = (text: string) => text.replace(/\s+/g, ' ')
const PROMPT: string = buildPrompt({ base: 'a', head: 'b', files: ['src/x.ts'], diff: '+x' })
/** Rule `id` as each live surface states it (the shipped worker preamble and reviewer prompt carry it verbatim). */
function surfaces(id: string) {
  const worker = renderSeamWorkerRules([id]).join('\n')
  const reviewer = renderSeamReviewerRules({ ids: [id] })
  assert.ok(SEAM_CONTRACT_PREAMBLE.includes(worker), `worker preamble is missing ${id}`)
  assert.ok(PROMPT.includes(reviewer), `reviewer prompt is missing ${id}`)
  return { worker: unwrap(worker), reviewer: unwrap(reviewer) }
}

test('R6 blocks silent default-scope fallbacks and StateUniverse-blind cross-fork comparisons everywhere', () => {
  const r6 = SEAM_RULES_CONTRACT.find(r => r.id === 'R6')
  assert.equal(r6?.severity, 'P0')
  assert.equal(r6?.p0Scope, 'all')
  for (const [name, text] of Object.entries(surfaces('R6')))
    for (const clause of [
      '`string | null`',
      'access-control or permissive scope',
      'closed discriminated union',
      '`assertNever`',
      'exchanges or grants across forks without checking `stateUniverse`',
    ])
      assert.ok(text.includes(clause), `${name} R6 is missing: ${clause}`)
  assert.equal(seamFindingSeverity('R6', 'src/server/engine/x.ts', 'P0'), 'P0')
})

test('R8 flags duplicated non-kernel reject-code tables as an advisory naming the live registry', async () => {
  const { worker, reviewer } = surfaces('R8')
  assert.ok(worker.includes('no non-kernel switch, set, or map that re-lists kernel reject codes'))
  const advisory = reviewer.slice(reviewer.indexOf('P1 only, never blocks:'))
  assert.ok(advisory.includes('duplicated non-kernel reject-code tables'))
  for (const text of [worker, reviewer])
    assert.ok(text.includes(`\`${REJECT_CODE_REGISTRY_PATH}\``))
  // The module the rule sends authors to is the real, exhaustive, fail-safe classifier.
  const registry = (await import(join(ROOT, REJECT_CODE_REGISTRY_PATH))) as typeof RejectLattice
  const refuted = Object.keys(REFUTED_KERNEL_REJECT_CODES)
  assert.ok(refuted.length > 0)
  assert.deepEqual(
    refuted.filter(code => !registry.isClassifiedRejectCode(code)),
    [],
  )
  assert.equal(registry.classifyKernelRejectCode('unregistered_code_x'), 'inconclusive')
  assert.ok(reviewer.split('Allowlist:')[1]?.includes('reject-codes/*.ts'))
})

test('no R9, and a P0 still needs a concrete failing execution path', () => {
  assert.deepEqual(SEAM_RULE_IDS, ['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8'])
  for (const clause of [
    'Every P0 MUST cite the exact file:line, the rule ID, and a concrete failing execution path',
    'If you cannot name that path, the finding is not P0.',
  ])
    assert.ok(unwrap(SEAM_SEVERITY_CONTRACT_TEXT).includes(clause), clause)
})

const tmp = mkdtempSync(join(tmpdir(), 'canonical-adt-gate-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
const repo = join(tmp, 'repo')
const git = (...args: string[]) =>
  execFileSync('git', ['-c', 'user.email=qa@example.test', '-c', 'user.name=qa', ...args], {
    cwd: repo,
    encoding: 'utf8',
  }).trim()
const put = (rel: string, text: string) => {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), text)
}
const bodyPair = (name: string) =>
  `export interface ${name} { body: string; bodyTruncated: boolean }\n`

/** Spawn the real gate CLI on the fixture repo with a ledger audited at `lastAuditedSha`. */
function gate(lastAuditedSha: string | null, redLock = join(tmp, 'no.lock')) {
  const ledger = join(tmp, 'ledger.json')
  writeFileSync(
    ledger,
    JSON.stringify({ lastAuditedSha, rotationCursor: 0, runs: [], findings: {} }),
  )
  const script = join(ROOT, 'scripts/bug-hunt-gate.mjs')
  const args = ['--json', '--repo', repo, '--ledger', ledger, '--red-lock', redLock]
  const res = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr)
  return JSON.parse(res.stdout)
}

test('the gate CLI emits the top ADT-debt clusters on RUN_FULL only', () => {
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  put('src/server/alpha/one/a.ts', bodyPair('A1') + bodyPair('A2') + bodyPair('A3'))
  put('src/server/beta/two/b.ts', bodyPair('B1') + bodyPair('B2'))
  put('src/server/gamma/three/c.ts', bodyPair('C1'))
  git('add', '.')
  git('commit', '-qm', 'base')

  const full = gate(null)
  assert.equal(full.action, 'RUN_FULL')
  const ranked = rankClusters(scanRepo(repo).hits)
  assert.equal(ranked.length, 3)
  assert.deepEqual(full.adtDebtHotspots, ranked.slice(0, 2))
  assert.deepEqual(
    full.adtDebtHotspots.map((c: { cluster: string; count: number }) => [c.cluster, c.count]),
    [
      ['alpha/one', 3],
      ['beta/two', 2],
    ],
  )
  for (const lens of full.lenses)
    assert.deepEqual(
      lens.adtDebtHotspots,
      lens.lens === 'golden-arch' ? full.adtDebtHotspots : undefined,
      lens.lens,
    )

  const soak = gate(git('rev-parse', 'HEAD'))
  assert.equal(soak.action, 'SOAK_ONLY')
  assert.deepEqual(
    soak.lenses.map((l: { lens: string }) => l.lens),
    full.lenses.map((l: { lens: string }) => l.lens),
  )
  const redLock = join(tmp, 'main-red.lock')
  writeFileSync(redLock, 'red main\n')
  const red = gate(null, redLock)
  assert.equal(red.action, 'YIELD_RED_MAIN')
  for (const out of [soak, red]) assert.ok(!JSON.stringify(out).includes('adtDebtHotspots'))
})

/** A repo of its own with its own kernel manifest, and the real gate CLI run on it. */
function kernelFixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'gate-kernel-scope-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const ledger = join(dir, 'ledger.json')
  const run = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=qa@example.test', '-c', 'user.name=qa', ...args], {
      cwd: root,
      encoding: 'utf8',
    }).trim()
  const commit = (files: Record<string, string>) => {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    run('add', '.')
    run('commit', '-qm', 'files')
    return run('rev-parse', 'HEAD')
  }
  const cli = (script: string, ...args: string[]) => {
    const argv = [join(ROOT, script), '--json', '--repo', root, '--ledger', ledger, ...args]
    const env = { ...process.env, KOVO_GATE_STATE_DIR: dir }
    const res = spawnSync(process.execPath, argv, { encoding: 'utf8', env })
    assert.equal(res.status, 0, res.stderr)
    return JSON.parse(res.stdout)
  }
  mkdirSync(root)
  run('init', '-q', '-b', 'main')
  return { dir, ledger, commit, cli }
}
const manifest = (...files: string[]) => JSON.stringify({ version: 1, files })
const MANIFEST = 'scripts/kernel-manifest.json'

test('bug-hunt gate: kernel code reaches the hunt only through delta shards', t => {
  const { dir, ledger, commit, cli } = kernelFixture(t)
  const base = commit({
    [MANIFEST]: manifest('src/server/mixed/a.ts', 'src/server/mixed/b.ts', 'src/server/half/a.ts'),
    // Unlisted, but under the kernel directories: kernel files by path.
    'src/server/kernel/k.ts': '1\n',
    'src/server/proof-kernel/p.ts': '1\n',
    'src/server/mixed/a.ts': '1\n',
    'src/server/mixed/b.ts': '1\n',
    'src/server/mixed/plain.ts': '1\n',
    // Test files never count: they must not turn a mostly-kernel directory into a plain one.
    'src/server/mixed/x.test.ts': '1\n',
    'src/server/mixed/y.test.ts': '1\n',
    'src/server/half/a.ts': '1\n',
    'src/server/half/b.ts': '1\n',
    'src/server/plain/a.ts': '1\n',
    'src/server/third/a.ts': '1\n',
    'src/server/kernel/one/debt.ts': bodyPair('K1') + bodyPair('K2'),
    'src/server/third/one/debt.ts': bodyPair('T1'),
  })
  commit({ 'src/server/kernel/k.ts': '2\n'.repeat(300) })
  const fixedAt = new Date(Date.now() + 60_000).toISOString()
  const findings = Object.fromEntries(
    Object.entries({
      'src/server/kernel/k.ts': 9,
      'src/server/proof-kernel/p.ts': 8,
      'src/server/mixed/plain.ts': 7,
      'src/server/mixed/a.ts': 1,
      'src/server/half/b.ts': 6,
      'src/server/plain/a.ts': 5,
      'src/server/third/a.ts': 5,
    }).flatMap(([file, n]) =>
      Array.from({ length: n }, (_, i) => {
        const id = `${file}#${i}`
        const history = [{ at: fixedAt, status: 'fixed', fixBranch: null }]
        return [id, { id, file, severity: 'P1', status: 'fixed', updatedAt: fixedAt, history }]
      }),
    ),
  )
  // 13 is past the lens count: a cursor stored under a longer lens list still loads, wrapped.
  const seed = { lastAuditedSha: base, rotationCursor: 13, runs: [], findings }
  writeFileSync(ledger, JSON.stringify(seed))
  const out = cli('scripts/bug-hunt-gate.mjs', '--red-lock', join(dir, 'no.lock'))
  assert.equal(out.action, 'RUN_FULL')

  const names = out.lenses.map((l: { lens: string }) => l.lens)
  assert.deepEqual(names, [
    'storage-ui-mcp',
    'c16-protocol-floor',
    'real-cve-circularity',
    'lifecycle-concurrency',
    'accel-vel-infra',
    'golden-arch',
  ])
  assert.equal(out.rotationCursor, 13 % names.length)
  const scoped = out.lenses.filter((l: { scope?: string }) => l.scope !== undefined)
  assert.deepEqual(
    scoped.map((l: { lens: string }) => l.lens),
    ['c16-protocol-floor'],
  )
  assert.match(scoped[0].scope, /^only files that are no kernel files/)

  // kernel, proof-kernel and mixed (2 of 3) are passed over; half (1 of 2) is not mostly kernel.
  assert.deepEqual(
    out.hotspotLenses.map((l: { paths: string[] }) => l.paths),
    [['src/server/half'], ['src/server/plain']],
  )
  assert.deepEqual(
    out.adtDebtHotspots.map((c: { cluster: string }) => c.cluster),
    ['third/one'],
  )
  const swept = new Set(out.siblingSweeps.map((s: { file: string }) => s.file))
  assert.deepEqual([...swept].sort(), [
    'src/server/half/b.ts',
    'src/server/mixed/plain.ts',
    'src/server/plain/a.ts',
    'src/server/third/a.ts',
  ])
  assert.deepEqual(
    out.deltaShards.flatMap((s: { files: string[] }) => s.files),
    ['src/server/kernel/k.ts'],
  )
})

test('shift-left gate: no kernel lens, and protocol-codecs follows the kernel manifest', t => {
  const { commit, cli } = kernelFixture(t)
  const lenses = (): { id: string; scopeGlobs: string[] }[] => {
    const out = cli('scripts/shift-left-gate.mts', '--no-pool-check')
    assert.equal(out.action, 'RUN_SWEEP')
    return out.recommendedLenses
  }
  const protocol = () => lenses().find(l => l.id === 'protocol-codecs')?.scopeGlobs
  commit({
    [MANIFEST]: manifest('src/server/protocol/ir.ts'),
    'src/server/protocol/ir.ts': '1\n',
    'src/server/protocol/target.ts': '1\n',
    'src/server/protocol/codecs/form.ts': '1\n',
  })
  const ids = lenses().map(l => l.id)
  assert.equal(ids.length, 11)
  assert.ok(!ids.includes('kernel-oracles'))
  assert.deepEqual(protocol(), [
    'src/server/protocol/codecs/form.ts',
    'src/server/protocol/target.ts',
  ])

  commit({ [MANIFEST]: manifest('src/server/protocol/ir.ts', 'src/server/protocol/target.ts') })
  assert.deepEqual(protocol(), ['src/server/protocol/codecs/form.ts'])
})
