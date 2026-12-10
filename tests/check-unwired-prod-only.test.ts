import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT = resolve(dirname(fileURLToPath(import.meta.url)), '../scripts/check-unwired.ts')

interface ProdOnlyJson {
  mode: string
  testOnlyExports: Array<{ key: string; loc: number; testImporters: string[] }>
  testOnlyFiles: Array<{ file: string; loc: number; testImporters: string[] }>
}

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
}

function runCli(
  root: string,
  extra: string[] = [],
): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync(
    process.execPath,
    [SCRIPT, '--prod-only', '--json', '--root', root, ...extra],
    { encoding: 'utf8' },
  )
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
}

describe('check-unwired --prod-only', () => {
  const root = mkdtempSync(join(tmpdir(), 'check-unwired-prod-only-'))
  after(() => rmSync(root, { recursive: true, force: true }))

  writeTree(root, {
    'src/server.ts':
      "import { liveHelper } from './server/live.ts'\nexport const boot = () => liveHelper()\n",
    'src/server/live.ts': 'export function liveHelper(): number {\n  return 1\n}\n',
    'src/server/types-only.ts':
      'export interface Shape { a: number }\nexport const shapeDefault = 1\n',
    'src/server/uses-types.ts':
      "import type { Shape } from './types-only.ts'\nexport const read = (s: Shape) => s.a\n",
    'tests/live.test.ts': "import { liveHelper } from '../src/server/live.ts'\nliveHelper()\n",
    'tests/types.test.ts':
      "import { shapeDefault } from '../src/server/types-only.ts'\nvoid shapeDefault\n",
    'tests/dead.test.ts': "import { deadHelper } from '../src/server/dead.ts'\ndeadHelper()\n",
    'src/server/dead.ts': 'export function deadHelper(): number {\n  return 2\n}\n// padding\n',
  })

  it('reports test-only exports/files and ignores prod-imported ones (exit 0 in report mode)', () => {
    const res = runCli(root)
    assert.equal(res.status, 0, res.stderr)
    const json = JSON.parse(res.stdout) as ProdOnlyJson
    assert.equal(json.mode, 'prod-only')
    const exportKeys = json.testOnlyExports.map(e => e.key)
    assert.ok(exportKeys.includes('src/server/dead.ts::deadHelper'), exportKeys.join(','))
    assert.ok(
      !exportKeys.includes('src/server/live.ts::liveHelper'),
      'prod-imported export must not be reported',
    )
    assert.deepEqual(
      json.testOnlyFiles.map(f => [f.file, f.testImporters]),
      [['src/server/dead.ts', ['tests/dead.test.ts']]],
      'type-only prod importers keep a module live; prod-imported modules never reported',
    )
    assert.equal(json.testOnlyFiles[0]!.loc, 5)
  })

  it('--fail-on-test-only exits 1 while a test-only export exists and 0 once removed', () => {
    const failing = runCli(root, ['--fail-on-test-only'])
    assert.equal(failing.status, 1, failing.stderr)

    rmSync(join(root, 'src/server/dead.ts'))
    rmSync(join(root, 'tests/dead.test.ts'))
    rmSync(join(root, 'tests/types.test.ts'))
    const clean = runCli(root, ['--fail-on-test-only'])
    assert.equal(clean.status, 0, clean.stderr)
    const json = JSON.parse(clean.stdout) as ProdOnlyJson
    assert.deepEqual(json.testOnlyExports, [])
    assert.deepEqual(json.testOnlyFiles, [])
  })
})
