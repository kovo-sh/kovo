/**
 * QA-05ED c60-5548717b25: `no-unsealed-response-json-read` catches every last-wins JSON fold the kernel can reach
 * (`.responseJson`, `toRecord(...)` / `parseRecJson(...)` record helpers, `step.json`), passes a read gated on a host
 * seal primitive (directly or through a same-file declaration), and keeps its legacy allowlists shrink-only (a stale
 * entry fails; a sealed file such as `hydrate-4.ts` / `oracle-invariants-8.ts` or any new file is never allowlisted).
 * Every case spawns the real `scripts/check-repo-invariants.mts` CLI over a fresh temp tree.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const RUNNER = fileURLToPath(new URL('../scripts/check-repo-invariants.mts', import.meta.url))
const ID = 'no-unsealed-response-json-read'
const K = 'src/server/kernel'
const scratch = mkdtempSync(join(tmpdir(), 'kovo-unsealed-json-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

let trees = 0
function violations(files: Readonly<Record<string, string>>): string[] {
  const root = join(scratch, `t${(trees += 1)}`)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const r = spawnSync(process.execPath, [RUNNER, '--root', root, '--only', ID, '--json'], {
    encoding: 'utf8',
  })
  assert.ok(r.status === 0 || r.status === 1, `runner exited ${r.status}: ${r.stderr}`)
  const report = JSON.parse(r.stdout) as {
    rules: readonly { id: string; violations: readonly string[] }[]
  }
  const rule = report.rules.find(x => x.id === ID)
  assert.ok(rule, `${ID} did not run`)
  return [...rule.violations]
}

const only = (rel: string, text: string): string[] => violations({ [rel]: text })

describe(ID, () => {
  test('flags `.responseJson`, record-helper and `step.json` folds in a new kernel file', () => {
    const v = only(
      `${K}/oracles/fresh-oracle.ts`,
      [
        'export const a = (f) => f.responseJson',
        'export const b = (params, e) => params.toRecord(e)',
        'export const c = (rec) => parseRecJson(rec)',
        'export const d = (step) => step.json',
        'export const e = (x) => x.step.json',
        '',
      ].join('\n'),
    )
    assert.equal(v.length, 3, v.join('\n'))
    assert.match(
      v.find(m => m.includes('responseJson'))!,
      /fresh-oracle\.ts:1 /,
    )
    assert.match(
      v.find(m => m.includes('record helper'))!,
      /fresh-oracle\.ts:2,3 /,
    )
    assert.match(
      v.find(m => m.includes('step.json'))!,
      /fresh-oracle\.ts:4,5 /,
    )
  })

  test('a read gated on a seal primitive (directly or via a same-file declaration) passes', () => {
    const v = only(
      `${K}/support/hydrate-4.ts`,
      [
        "import { repeatsJsonKey } from '../wire-body-dispatch.ts'",
        'const ambiguous = (body) => repeatsJsonKey(body)',
        'const veto = (step) => ambiguous(step.body)',
        'export const served = (step) => (veto(step) ? null : step.json)',
        'export function bal(params, e) {',
        '  const r = params.toRecord(e)',
        '  return repeatsJsonKey(r.body) ? null : parseRecJson(r)',
        '}',
        'export const write = (step, j) => { step.json = j }',
        "export const s = 'step.json toRecord(e)'",
        '',
      ].join('\n'),
    )
    assert.deepEqual(v, [])
  })

  test('an unrelated declaration naming no seal primitive is still flagged beside a sealed one', () => {
    const v = only(
      `${K}/invariants/oracle-invariants-8.ts`,
      [
        "import { decodeRawWireJson } from '../evidence-view/wire-completeness.ts'",
        'export const sealed = (step) => decodeRawWireJson(step.body) ?? step.json',
        'export const raw = (step) => step.json',
        '',
      ].join('\n'),
    )
    assert.equal(v.length, 1, v.join('\n'))
    assert.match(v[0]!, /oracle-invariants-8\.ts:3 reads the last-wins `step\.json` fold/)
  })

  test('sealed files are never allowlisted: hydrate-4 / hydrate-5 helper folds and oracle-invariants-8 step.json', () => {
    // hydrate-5 stays a legacy `step.json` reader only: its listed step read passes, its helper fold never does
    for (const rel of [`${K}/support/hydrate-4.ts`, `${K}/support/hydrate-5.ts`]) {
      const v = only(rel, 'export const f = (rec, step) => [parseRecJson(rec), step.json]\n')
      if (rel.endsWith('hydrate-4.ts'))
        assert.ok(
          v.some(m => m.includes('step.json')),
          v.join('\n'),
        )
      assert.equal(v.filter(m => m.includes('record helper')).length, 1, `${rel}: ${v.join('\n')}`)
    }
    const v = only(
      `${K}/invariants/oracle-invariants-8.ts`,
      'export const f = (step) => step.json\n',
    )
    assert.equal(v.length, 1, v.join('\n'))
  })

  test('legacy allowlists stay shrink-only: a listed live file with no unsealed read is stale', () => {
    const clean = 'export const f = (x) => x\n'
    const v = violations({
      [`${K}/support/hydrate-3.ts`]: clean,
      [`${K}/receipts/proof-receipt-7.ts`]: clean,
      [`${K}/oracles/tenancy-visibility.ts`]: clean,
    })
    assert.equal(v.length, 4, v.join('\n')) // hydrate-3 sits on both the helper and step.json lists
    assert.ok(
      v.some(m =>
        m.startsWith(
          "stale LEGACY_REC_HELPER_ALLOWLIST entry 'src/server/kernel/support/hydrate-3.ts'",
        ),
      ),
    )
    assert.ok(
      v.some(m =>
        m.startsWith(
          "stale LEGACY_STEP_JSON_ALLOWLIST entry 'src/server/kernel/receipts/proof-receipt-7.ts'",
        ),
      ),
    )
    assert.ok(
      v.some(m =>
        m.startsWith(
          "stale LEGACY_RESPONSE_JSON_ALLOWLIST entry 'src/server/kernel/oracles/tenancy-visibility.ts'",
        ),
      ),
    )
  })

  test('a still-listed legacy file keeps its unsealed reads allowed', () => {
    assert.deepEqual(
      only(
        `${K}/support/hydrate-3.ts`,
        'export const f = (rec, step) => [parseRecJson(rec), step.json]\n',
      ),
      [],
    )
    assert.deepEqual(
      only(`${K}/receipts/proof-receipt-7.ts`, 'export const f = (step) => step.json\n'),
      [],
    )
  })
})
