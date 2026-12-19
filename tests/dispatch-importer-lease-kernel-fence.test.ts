// RELAX-LEASING (a) hard fence vs pre-dispatch test-importer expansion: a NON-kernel job's literal lease must never
// auto-lease a kernel / parity fenced test (`isKernelFencedPath`: `tests/kernel-parity-pin.test.ts`, `tests/parity/**`)
// just because that test imports a leased non-manifest source. Once auto-leased, the fenced file is in-lease and the
// landing overrun classifier (which only inspects outOfLease) never sees it. Clean twin: an ordinary importer still
// expands. Real git repos, the real expansion primitive, the real DAG lease admission.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { expandDirectTestImportersForLease } from '../scripts/lib/dispatch-lease-rules.mts'
import { isKernelFencedPath } from '../scripts/lib/dispatch-lease-overrun.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
type LeaseNode = { id: string; lease: string[] }
const dagLease = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag-lease.mjs')).href
)) as {
  orderConcurrentLeases(nodes: object[], err: ErrorConstructor, ctx: object): LeaseNode[]
  auditLeaseFiles(
    node: { lease: string[] },
    touched: string[],
  ): { ok: boolean; outOfLease: string[] }
}

const HELPER = 'src/server/verify/replay/composite-grant-helpers.ts'
const PIN = 'tests/kernel-parity-pin.test.ts'
const PARITY_SUITE = 'tests/parity/corpus-shape.test.ts'
const PLAIN = 'tests/composite-grant-plain.test.ts'
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

function fenceRepo(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-importer-fence-')))
  roots.push(root)
  const files: Record<string, string> = {
    // Neither the helper nor the pin harness is a kernel-manifest file (matches HEAD).
    'scripts/kernel-manifest.json': JSON.stringify({ files: ['src/server/kernel/k.ts'] }),
    'src/server/kernel/k.ts': 'export const k = 1\n',
    [HELPER]: 'export const buildCompositeVerifyOptionsFromGrant = () => 1\n',
    [PIN]:
      "import { buildCompositeVerifyOptionsFromGrant as b } from '../src/server/verify/replay/composite-grant-helpers.ts'\nvoid b\n",
    [PARITY_SUITE]:
      "import { buildCompositeVerifyOptionsFromGrant as b } from '../../src/server/verify/replay/composite-grant-helpers.ts'\nvoid b\n",
    [PLAIN]:
      "import { buildCompositeVerifyOptionsFromGrant as b } from '../src/server/verify/replay/composite-grant-helpers.ts'\nvoid b\n",
  }
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', root, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'seed')
  return root
}

describe('test-importer lease expansion honours the kernel / parity fence', () => {
  test('fixture premise: pin + parity suite are fenced, the plain importer is not', () => {
    assert.equal(isKernelFencedPath(PIN), true)
    assert.equal(isKernelFencedPath(PARITY_SUITE), true)
    assert.equal(isKernelFencedPath(PLAIN), false)
  })

  test('primitive: a non-kernel literal lease expands to plain importers only (clean twin kept)', () => {
    const repo = fenceRepo()
    const r = expandDirectTestImportersForLease([HELPER], repo)
    assert.equal(r.kind, 'expanded')
    if (r.kind !== 'expanded') return
    assert.ok(r.files.includes(PLAIN), 'clean twin: ordinary importer still auto-leases')
    assert.deepEqual(
      r.files.filter(isKernelFencedPath),
      [],
      'fenced tests must never be auto-leased to a non-kernel job',
    )
  })

  test('DAG admission: a non-kernel job never gains a fenced test, so landing cannot wave it through', () => {
    const repo = fenceRepo()
    const state = mkdtempSync(join(dirname(repo), 'state-'))
    const lines: string[] = []
    const [w] = dagLease.orderConcurrentLeases(
      [{ id: 'w', dependsOn: [], lease: [HELPER], job: { mode: 'implement', stream: 'w' } }],
      Error,
      {
        repoRoot: repo,
        env: { ...process.env, KOVO_STATE_DIR: state },
        say: (l: string) => lines.push(l),
      },
    )
    assert.ok(w?.lease.includes(PLAIN), lines.join('\n'))
    assert.deepEqual(w?.lease.filter(isKernelFencedPath), [], lines.join('\n'))
    // Landing consequence: an edit to the pin must stay out of lease (and hit the fence at classification).
    assert.deepEqual(dagLease.auditLeaseFiles({ lease: w!.lease }, [PIN]).outOfLease, [PIN])
  })

  test('HEAD: the real helper lease never auto-leases the real parity pin harness', () => {
    const r = expandDirectTestImportersForLease([HELPER], REPO_ROOT)
    assert.equal(r.kind, 'expanded')
    if (r.kind !== 'expanded') return
    assert.equal(
      r.files.includes(PIN),
      false,
      `auto-leased fenced: ${r.files.filter(isKernelFencedPath)}`,
    )
  })
})
