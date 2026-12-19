/**
 * `## Deliverable Check` `production_caller` rule + Design-Jam enforcement (DESIGN-JAM-META-V2 option b):
 * a deliverable exported but referenced only from tests fails closed naming the missing production caller, and a
 * brief whose heading cites a `DESIGN-JAM-<ID>: <option>` authority must carry (and pass) its manifest even on a
 * non-cutover stream slug. CLI cases spawn the real `scripts/check-cutover-manifest.mts` / `check-worker-brief.mjs`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  deliverableCheckRequirement,
  evaluateDeliverableCheck,
  parseDeliverableCheck,
  validateMustExistRules,
} from '../scripts/lib/cutover-manifest-check.mts'

const CLI = new URL('../scripts/check-cutover-manifest.mts', import.meta.url).pathname
const LINT = new URL('../scripts/check-worker-brief.mjs', import.meta.url).pathname
const EXPORTER = 'export function mintWidget(): number {\n  return 1\n}\nexport type WidgetT = { a: 1 }\n'

function repo(t: TestContext, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-deliverable-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  return dir
}

function brief(rules: unknown[], heading = '# Stream: feat-widget'): string {
  const json = JSON.stringify({ must_exist: rules })
  return `${heading}\n\n## Goal\nship it\n\n## Deliverable Check\n\n\`\`\`json\n${json}\n\`\`\`\n`
}

async function check(dir: string, rules: unknown[]) {
  const parsed = parseDeliverableCheck(brief(rules))
  assert.equal(parsed.kind, 'present', JSON.stringify(parsed))
  if (parsed.kind !== 'present') throw new Error('unreachable')
  return evaluateDeliverableCheck(parsed.manifest, dir)
}

const RULE = { kind: 'production_caller', file: 'src/widget.ts', export: 'mintWidget' }

test('production_caller passes when a src/ file imports and calls the export', async t => {
  const dir = repo(t, {
    'src/widget.ts': EXPORTER,
    'src/app/run.ts': "import { mintWidget as mint } from '../widget.ts'\nexport const x = mint()\n",
  })
  assert.deepEqual(await check(dir, [RULE]), [])
})

test('production_caller accepts .js specifiers and destructured dynamic imports', async t => {
  const dir = repo(t, {
    'src/widget.ts': EXPORTER,
    'src/a.ts': "import { mintWidget } from './widget.js'\nexport const table = { mintWidget }\n",
  })
  assert.deepEqual(await check(dir, [RULE]), [])
  const dyn = repo(t, {
    'src/widget.ts': EXPORTER,
    'src/b.ts': "export async function go() {\n  const { mintWidget: m } = await import('./widget.ts')\n  return m()\n}\n",
  })
  assert.deepEqual(await check(dyn, [RULE]), [])
})

test('production_caller fails closed when only tests call the export', async t => {
  const dir = repo(t, {
    'src/widget.ts': EXPORTER,
    'src/other.ts': 'export const y = 2\n',
    'src/widget.test.ts': "import { mintWidget } from './widget.ts'\nmintWidget()\n",
    'tests/widget.test.ts': "import { mintWidget } from '../src/widget.ts'\nmintWidget()\n",
  })
  const failures = await check(dir, [RULE])
  assert.equal(failures.length, 1)
  assert.equal(failures[0]!.code, 'DELIVERABLE_MISSING')
  assert.match(failures[0]!.detail, /no production caller/)
  assert.match(failures[0]!.detail, /only test callers: src\/widget\.test\.ts:2/)
})

test('production_caller fails on import-only, type-only, and unexported symbols', async t => {
  const importOnly = repo(t, {
    'src/widget.ts': EXPORTER,
    'src/a.ts': "import { mintWidget } from './widget.ts'\nexport const z = 1\n",
    'src/b.ts': "import type { WidgetT } from './widget.ts'\nexport const w: WidgetT = { a: 1 }\n",
  })
  assert.equal((await check(importOnly, [RULE])).length, 1)
  assert.equal(
    (await check(importOnly, [{ ...RULE, export: 'WidgetT' }]))[0]?.detail.includes('no production caller'),
    true,
  )
  const unexported = repo(t, {
    'src/widget.ts': 'function mintWidget() {}\nmintWidget()\n',
    'src/a.ts': "import { mintWidget } from './widget.ts'\nmintWidget()\n",
  })
  const [f] = await check(unexported, [RULE])
  assert.equal(f?.detail, 'src/widget.ts does not export mintWidget')
})

test('production_caller honours callerGlob and rejects bad schema', async t => {
  const dir = repo(t, {
    'scripts/lib/w.mts': EXPORTER,
    'scripts/run.mts': "import { mintWidget } from './lib/w.mts'\nmintWidget()\n",
  })
  const rule = { ...RULE, file: 'scripts/lib/w.mts', callerGlob: 'scripts/**/*.mts' }
  assert.deepEqual(await check(dir, [rule]), [])
  const [noFiles] = await check(dir, [{ ...rule, callerGlob: 'src/**/*.ts' }])
  assert.match(noFiles!.detail, /matched 0 non-test source files/)
  const bad = parseDeliverableCheck(brief([{ ...RULE, export: 'a-b', extra: 1 }]))
  assert.equal(bad.kind, 'invalid')
  // DAG `requires` stays snapshot-evaluable: production_caller is a brief-manifest-only kind.
  assert.equal(validateMustExistRules([RULE], 'requires').length, 1)
})

test('deliverableCheckRequirement: cutover slug or Design-Jam heading requires; legacy briefs stay optional', () => {
  const jam = '# Stream: feat-x (`DESIGN-JAM-META-V2: b` — add rule)\n\nbody'
  assert.equal(deliverableCheckRequirement({ stream: 'feat-x', brief: jam }).kind, 'required')
  assert.equal(deliverableCheckRequirement({ stream: 'app-cutover-r2', brief: '' }).kind, 'required')
  const prose = '# Stream: feat-x\n\nmentions DESIGN-JAM-META-V2: b in prose only'
  assert.equal(deliverableCheckRequirement({ stream: 'feat-x', brief: prose }).kind, 'optional')
})

function runCli(args: string[]) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' })
}

test('CLI: a Design-Jam brief on a non-cutover slug fails closed when the block is absent or a deliverable dropped', async t => {
  const jamHead = '# Stream: feat-widget (`DESIGN-JAM-WIDGET: a` — widget)'
  const dir = repo(t, {
    'src/widget.ts': EXPORTER,
    'absent.md': `${jamHead}\n\n## Goal\nship it\n`,
    'legacy.md': '# Stream: feat-widget\n\n## Goal\nship it\n',
    'dropped.md': brief([RULE, { kind: 'file', path: 'src/dropped.ts' }], jamHead),
  })
  const absent = runCli(['--brief', join(dir, 'absent.md'), '--repo', dir, '--stream', 'feat-widget'])
  assert.equal(absent.status, 1, absent.stderr)
  assert.match(absent.stderr, /Design-Jam stream \(`DESIGN-JAM-WIDGET: a`\) requires a "## Deliverable Check"/)
  const legacy = runCli(['--brief', join(dir, 'legacy.md'), '--repo', dir, '--stream', 'feat-widget'])
  assert.equal(legacy.status, 0, legacy.stderr)
  const dropped = runCli(['--brief', join(dir, 'dropped.md'), '--repo', dir, '--stream', 'feat-widget'])
  assert.equal(dropped.status, 1)
  assert.match(dropped.stderr, /DELIVERABLE_MISSING production_caller of mintWidget/)
  assert.match(dropped.stderr, /DELIVERABLE_MISSING file src\/dropped\.ts/)
  writeFileSync(join(dir, 'src/dropped.ts'), "import { mintWidget } from './widget.ts'\nmintWidget()\n")
  const fixed = runCli(['--brief', join(dir, 'dropped.md'), '--repo', dir, '--stream', 'feat-widget'])
  assert.equal(fixed.status, 0, fixed.stderr)
})

test('brief lint CLI: a Design-Jam brief without a Deliverable Check is rejected', t => {
  const dir = repo(t, {
    'b.md': '# Stream: feat-widget (`DESIGN-JAM-WIDGET: a`)\n\n## Goal\nship it\n',
    'legacy.md': '# Stream: feat-widget\n\n## Goal\nship it\n',
  })
  const r = spawnSync(process.execPath, [LINT, join(dir, 'b.md')], { encoding: 'utf8' })
  assert.equal(r.status, 1)
  assert.match(`${r.stdout}${r.stderr}`, /\[deliverable-check-required\]/)
  const legacy = spawnSync(process.execPath, [LINT, join(dir, 'legacy.md')], { encoding: 'utf8' })
  assert.equal(legacy.status, 0, legacy.stdout)
})
