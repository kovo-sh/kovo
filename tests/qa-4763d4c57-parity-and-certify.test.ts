/**
 * QA 4763d4c57 script-hygiene pins (Rung 1, real processes, synthetic salt only):
 *   p3 - `audit-confirmation-consistency.ts` parity discovery admits a closed-vocabulary `v: 2` TpScenario named by its
 *        canonical content-hash stem (no `id` field) next to `tests/parity/corpus/*.json`, which stay discovered.
 *   n1 - `benchmark-agentic-matrix.ts --certify` fails closed when any planned cohort cell is lost or failed: non-zero
 *        exit naming the exact cell labels, and the matrix artifact is stamped non-certifying (never a partial
 *        "certified" cohort). Clean twin: a complete cohort still certifies.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import { stampCertifyCohort } from '../scripts/lib/matrix-certify-cohort.ts'
import { bodyHash16, serializeCanonical, type TpScenario } from '../scripts/lib/tp-scenario.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO = join(import.meta.dirname, '..')
const AUDIT_SCRIPT = join(REPO, 'scripts/audit-confirmation-consistency.ts')
const MATRIX_SCRIPT = join(REPO, 'scripts/benchmark-agentic-matrix.ts')

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function put(root: string, rel: string, text: string): void {
  const path = join(root, rel)
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

describe('p3: parity discovery handles content-addressed tp-scenarios', () => {
  test('a synthetic v2 tp-scenario passes beside a corpus case, which stays in the denominator', t => {
    const root = scratch(t, 'qa-4763-parity-')
    put(
      root,
      'tests/parity/corpus/case-tp.json',
      `${JSON.stringify(
        {
          id: 'case-tp',
          side: 'tp',
          archetype: 'fixture',
          canonicalLabel: { vulnClass: 'bola' },
          expected: { confirmed: true },
          personas: [
            { handle: 'alice', role: 'member', tenant: 't1' },
            { handle: 'bob', role: 'member', tenant: 't2' },
          ],
          exchanges: [
            { id: 'p1', arm: 'probe', method: 'GET', pathAndQuery: '/x', persona: 'bob' },
          ],
        },
        null,
        2,
      )}\n`,
    )
    const scenario: TpScenario = {
      v: 2,
      family: 'intra_rbac',
      defect: 'missing-role-gate',
      substrate: 'graphql',
      wire: { denialShape: 'status-403' },
      pk: 'int-seq',
      roles: 'member-admin',
      twins: ['role-gate'],
      status: { kind: 'active' },
    }
    put(
      root,
      `tests/parity/tp-scenarios/${bodyHash16(scenario)}.json`,
      serializeCanonical(scenario),
    )

    const res = spawnSync(process.execPath, [AUDIT_SCRIPT, '--json', '--root', root], {
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(res.status, 0, res.stderr)
    const cases = (
      JSON.parse(res.stdout) as { cases: Array<{ caseId: string; sourceFile: string }> }
    ).cases
    assert.deepEqual(
      cases.map(c => c.caseId),
      ['case-tp'],
    )
    assert.ok(cases.every(c => !c.sourceFile.includes('tp-scenarios')))
  })
})

describe('n1: --certify certifies the whole cohort or nothing', () => {
  const cells = ['a-seed1000101-grey-box', 'a-seed1000202-grey-box', 'a-seed1000303-grey-box'].map(
    label => ({ label }),
  )

  test('complete cohort certifies (clean twin); not-requested passes the parse-time reason through', () => {
    const ok = stampCertifyCohort({
      certifyRequested: true,
      nonCertifyingReason: null,
      expected: cells,
      results: cells.map(c => ({ ...c, ok: true, cellState: 'valid' })),
    })
    assert.equal(ok.kind, 'complete')
    assert.equal(ok.certifying, true)
    const off = stampCertifyCohort({
      certifyRequested: false,
      nonCertifyingReason: 'smoke',
      expected: cells,
      results: [],
    })
    assert.deepEqual(off, {
      kind: 'not_requested',
      certifying: false,
      nonCertifyingReason: 'smoke',
    })
  })

  test('lost, failed, inert, duplicated and unplanned cells all refuse certification with exact labels', () => {
    const stamp = stampCertifyCohort({
      certifyRequested: true,
      nonCertifyingReason: null,
      expected: cells,
      results: [
        { label: cells[1]!.label, ok: true, cellState: 'failed_inert' },
        { label: 'stray-cell', ok: true },
      ],
    })
    assert.equal(stamp.kind, 'incomplete')
    assert.equal(stamp.certifying, false)
    if (stamp.kind !== 'incomplete') return
    assert.deepEqual(stamp.missingCells, [cells[0]!.label, cells[2]!.label])
    assert.deepEqual(stamp.failedCells, [cells[1]!.label, 'stray-cell'].sort())
    assert.match(stamp.nonCertifyingReason, /a-seed1000101-grey-box/)
    const dup = stampCertifyCohort({
      certifyRequested: true,
      nonCertifyingReason: null,
      expected: cells,
      results: [...cells, cells[0]!].map(c => ({ ...c, ok: true })),
    })
    assert.equal(dup.kind, 'incomplete')
  })

  test('real CLI: lost cells exit non-zero, name every cell, and stamp the matrix non-certifying', async t => {
    const dir = scratch(t, 'qa-4763-certify-')
    const outDir = join(dir, 'out')
    const seeds = ['1000101', '1000202', '1000303']
    // --timeout-ms 1 reaps every child before it can write a scorecard: every planned cell is lost.
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [
        MATRIX_SCRIPT,
        '--certify',
        '--no-llm',
        '--no-ledger',
        '--apps',
        'acme-saas',
        '--modes',
        'grey-box',
        '--seeds',
        seeds.join(','),
        '--exposed-seeds',
        join(dir, 'EXPOSED_SEEDS.json'),
        '--out-dir',
        outDir,
        '--timeout-ms',
        '1',
        '--concurrency',
        '3',
      ],
      {
        cwd: REPO,
        env: { ...process.env, KOVO_RB_HELDOUT_SALT: 'qa-4763d4c57-certify-test-salt-01' },
        stdio: ['ignore', 'ignore', 'pipe'],
      },
    )
    let stderr = ''
    child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
    const code = await new Promise<number | null>(done =>
      child.once('close', exitCode => done(exitCode)),
    )
    assert.notEqual(code, 0, stderr)
    assert.match(stderr, /--certify cohort incomplete/)
    for (const seed of seeds) assert.ok(stderr.includes(`acme-saas-seed${seed}-grey-box`), stderr)
    const matrix = JSON.parse(readFileSync(join(outDir, 'matrix.json'), 'utf8')) as {
      certifying: boolean
      nonCertifyingReason: string | null
      failedCells?: string[]
    }
    assert.equal(matrix.certifying, false)
    assert.match(matrix.nonCertifyingReason ?? '', /^incomplete-certify-cohort/)
    assert.deepEqual(
      matrix.failedCells,
      seeds.map(seed => `acme-saas-seed${seed}-grey-box`),
    )
  })
})
