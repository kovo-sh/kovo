import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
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

describe('check-unwired content-hash parse cache', () => {
  const root = mkdtempSync(join(tmpdir(), 'check-unwired-parse-cache-'))
  const caches = mkdtempSync(join(tmpdir(), 'check-unwired-parse-cache-xdg-'))
  after(() => {
    rmSync(root, { recursive: true, force: true })
    rmSync(caches, { recursive: true, force: true })
  })

  writeTree(root, {
    'src/server.ts':
      "import * as ns from './server/ns.ts'\nimport { liveHelper } from './server/live.ts'\n" +
      'export const boot = () => liveHelper() + ns.nsValue\n',
    // './late.ts' does not exist yet: the cached entry records it as unresolved.
    'src/server/live.ts':
      "import { lateHelper } from './late.ts'\nexport function liveHelper(): number {\n  return lateHelper()\n}\n" +
      "export async function lazy(): Promise<number> {\n  const { lazyValue } = await import('./lazy.ts')\n" +
      '  return lazyValue\n}\n',
    'src/server/ns.ts': 'export const nsValue = 1\nexport const nsUnused = 2\n',
    'src/server/lazy.ts': 'export const lazyValue = 3\n',
    'src/server/dead.ts': 'export function deadHelper(): number {\n  return 2\n}\n',
    'tests/dead.test.ts': "import { deadHelper } from '../src/server/dead.ts'\ndeadHelper()\n",
  })

  const env = (cacheHome: string): NodeJS.ProcessEnv => {
    const e: NodeJS.ProcessEnv = { ...process.env, XDG_CACHE_HOME: cacheHome }
    delete e.KOVO_GATE_BASE_REF
    return e
  }
  const run = (cacheHome: string): { json: Record<string, unknown>; stderr: string } => {
    const res = spawnSync(process.execPath, [SCRIPT, '--json', '--root', root], {
      encoding: 'utf8',
      env: env(cacheHome),
    })
    assert.ok(res.status === 0 || res.status === 1, `exit ${res.status}: ${res.stderr}`)
    const json = JSON.parse(res.stdout) as Record<string, unknown>
    delete json.durationMs
    return { json, stderr: res.stderr }
  }
  const entries = (dir: string): Map<string, number> => {
    const out = new Map<string, number>()
    const walk = (d: string) => {
      for (const e of readdirSync(d, { withFileTypes: true })) {
        const full = join(d, e.name)
        if (e.isDirectory()) walk(full)
        else if (e.name.endsWith('.json')) out.set(full, statSync(full).mtimeMs)
      }
    }
    walk(dir)
    return out
  }
  const unwiredKeys = (json: Record<string, unknown>) =>
    (json.unwiredExports as Array<{ key: string }>).map(u => u.key)

  it('warm --json output equals cold, and a warm run re-reads instead of re-writing entries', () => {
    const shared = join(caches, 'shared')
    const cold = run(shared)
    const written = entries(shared)
    assert.equal(written.size, 6, 'one content-addressed entry per scanned file')
    const warm = run(shared)
    assert.deepEqual(warm.json, cold.json)
    assert.equal(warm.stderr, '')
    assert.deepEqual(entries(shared), written, 'warm run must hit every entry without rewriting')
    assert.ok(unwiredKeys(cold.json).includes('src/server/dead.ts::deadHelper'))
  })

  it('invalidates on content change and on a newly resolvable specifier; discards corrupt entries', () => {
    const shared = join(caches, 'shared')
    writeTree(root, {
      'src/server/late.ts': 'export function lateHelper(): number {\n  return 4\n}\n',
      'src/server/dead.ts':
        'export function deadHelper(): number {\n  return 2\n}\nexport const deadToo = 5\n',
    })
    const warm = run(shared)
    const fresh = run(join(caches, 'fresh'))
    assert.deepEqual(warm.json, fresh.json, 'stale facts leaked from the warm cache')
    assert.ok(unwiredKeys(warm.json).includes('src/server/dead.ts::deadToo'))
    assert.ok(
      !unwiredKeys(warm.json).includes('src/server/late.ts::lateHelper'),
      'live.ts must now import late.ts',
    )

    for (const path of entries(shared).keys()) writeFileSync(path, '{"truncated')
    const corrupt = run(shared)
    assert.deepEqual(corrupt.json, fresh.json)
    assert.match(corrupt.stderr, /check-unwired: parse cache .*discarded=7 /)
    assert.equal(run(shared).stderr, '', 'discarded entries are rewritten')
  })
})
