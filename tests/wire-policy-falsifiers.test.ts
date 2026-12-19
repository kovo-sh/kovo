/**
 * Real-process pin for `scripts/wire-policy-falsifiers.mts` F0-1: the default-premise census reads every inline
 * `intraRbacPin` block from `tests/parity/corpus/*.json` (the retired `INTRA_RBAC_PINS` table is gone), so a pin with a
 * `targetTenant` but no `premise` counts as a silent `RBAC_PREMISE_KEY_ROTATION` default injection.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CORPUS = join(ROOT, 'tests/parity/corpus')

test('F0-1 census counts default injections from inline corpus intraRbacPin blocks', t => {
  // Hermetic HOME: no `~/runs/proof-gt-latest.json` is read.
  const home = mkdtempSync(join(tmpdir(), 'wpf-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const res = spawnSync(process.execPath, ['scripts/wire-policy-falsifiers.mts', '--json'], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, HOME: home },
  })
  assert.equal(res.status, 0, res.stderr)
  const out = JSON.parse(res.stdout) as {
    schema: string
    f01: { defaultInjection: { helper: string; tpIds: string[]; fpIds: string[] } }
  }
  assert.equal(out.schema, 'wire_policy_falsifiers_v1')
  const want: string[] = []
  for (const f of readdirSync(CORPUS).filter(x => x.endsWith('.json'))) {
    const doc = JSON.parse(readFileSync(join(CORPUS, f), 'utf8')) as {
      id: string
      intraRbacPin?: Record<string, unknown>
    }
    const pin = doc.intraRbacPin
    if (pin && pin.premise === undefined && typeof pin.targetTenant === 'string') want.push(doc.id)
  }
  assert.ok(want.length > 0, 'the corpus pins at least one default-premise intraRbacPin case')
  const { helper, tpIds, fpIds } = out.f01.defaultInjection
  assert.equal(helper, 'RBAC_PREMISE_KEY_ROTATION')
  assert.deepEqual([...tpIds, ...fpIds].sort(), want.sort())
})
