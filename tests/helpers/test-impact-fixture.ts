/**
 * Shared hermetic mini-repo fixture for the reverse-import-graph test selector suites
 * (`tests/test-impact-graph-*.test.ts`, `scripts/lib/test-impact.ts`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { repoGuardTests } from '../../scripts/lib/test-impact-repo-guards.mts'
import {
  computeImpactedTests,
  gateMachineryFiles,
  type ImpactOptions,
  type ImpactResult,
} from '../../scripts/lib/test-impact.ts'
import { createImportGraphSession } from '../../scripts/lib/test-impact-session.ts'

export const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))
const FILLERS = 20

export function write(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
}

export const T = (body: string): string =>
  `import { test } from 'node:test'\n${body}\ntest('x', () => {})\n`

/** Hermetic mini-repo exercising every edge kind; FILLERS unrelated suites keep closures under 40%. */
export function makeFixture(t: { after: (fn: () => void) => void }): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-test-impact-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  write(
    root,
    'scripts/kernel-manifest.json',
    JSON.stringify({ version: 1, files: ['src/server/kernel/core.ts'] }),
  )
  write(
    root,
    'scripts/run-fast-tests.sh',
    'EXCLUDE_SPECS=(\n  "docker-live|tests/excluded.test.ts|needs docker"\n)\n' +
      'UI_TIER_PINNED=(\n  "ui-pinned|tests/ui-pinned.test.ts|chromium"\n)\n',
  )
  write(root, 'src/c.ts', 'export const c = 1\n')
  write(root, 'src/b.ts', "import { c } from './c.ts'\nexport const b = c + 1\n")
  write(root, 'src/a.ts', "import { b } from './b.js'\nexport const a = b + 1\n")
  write(root, 'src/dyn-target.ts', 'export const d = 1\n')
  write(root, 'src/barrel/inner.ts', 'export const inner = 1\n')
  write(root, 'src/barrel/index.ts', "export * from './inner.ts'\n")
  write(root, 'src/typeonly.ts', 'export interface Shape { n: number }\n')
  write(root, 'src/spawned-dep.ts', 'export const dep = 1\n')
  write(root, 'src/spawned.ts', "import { dep } from './spawned-dep.ts'\nconsole.log(dep)\n")
  write(root, 'src/plugins/p1.ts', 'export const p = 1\n')
  write(root, 'src/hub.ts', 'export const hub = 1\n')
  write(
    root,
    'src/server/kernel/core.ts',
    "import { kd } from '../../kdep.ts'\nexport const k = kd\n",
  )
  write(root, 'src/kdep.ts', 'export const kd = 1\n')
  write(
    root,
    'src/server/proof-kernel/pk.ts',
    "import { pd } from '../../pkdep.ts'\nexport const pk = pd\n",
  )
  write(root, 'src/pkdep.ts', 'export const pd = 1\n')
  write(root, 'src/server/storage/repo.ts', 'export const s = 1\n')
  write(root, 'src/server/boundary/auth.ts', 'export const g = 1\n')
  write(root, 'src/server/execution.ts', 'export const e = 1\n')
  write(root, 'src/skills/guide.md', '# guide\n')

  write(root, 'tests/transitive.test.ts', T("import { a } from '../src/a.ts'\nvoid a"))
  write(root, 'tests/dynamic.test.ts', T("const m = await import('../src/dyn-target.ts')\nvoid m"))
  write(
    root,
    'tests/barrel.test.ts',
    T("import { inner } from '../src/barrel/index.ts'\nvoid inner"),
  )
  write(
    root,
    'tests/typeonly.test.ts',
    T("import type { Shape } from '../src/typeonly.ts'\nconst s: Shape = { n: 1 }\nvoid s"),
  )
  write(
    root,
    'tests/spawner.test.ts',
    T(
      "import { join } from 'node:path'\nconst REPO_ROOT = process.cwd()\nexport const entry = join(REPO_ROOT, 'src', 'spawned.ts')",
    ),
  )
  write(
    root,
    'tests/template.test.ts',
    T("const name = 'p1'\nconst m = await import(`../src/plugins/${name}.ts`)\nvoid m"),
  )
  write(
    root,
    'tests/opaque.test.ts',
    T('const target = process.env.TARGET ?? "x"\nawait import(target).catch(() => null)'),
  )
  write(
    root,
    'tests/comment-only.test.ts',
    T("/**\n * Mentions `src/c.ts` and 'src/c.ts' only inside a comment.\n */\n// see 'src/c.ts'"),
  )
  write(
    root,
    'tests/string-fixture.test.ts',
    T(
      "export const fixture = `import { x } from '../src/does-not-exist.ts'\\nawait import('./nope.ts')`",
    ),
  )
  write(root, 'tests/excluded.test.ts', T("import { c } from '../src/c.ts'\nvoid c"))
  write(root, 'tests/ui-pinned.test.ts', T("import { c } from '../src/c.ts'\nvoid c"))
  write(root, 'tests/helpers/uses-c.ts', "export { c } from '../../src/c.ts'\n")
  write(root, 'tests/via-helper.test.ts', T("import { c } from './helpers/uses-c.ts'\nvoid c"))
  write(root, 'tests/kernel-parity-pin.test.ts', T(''))
  write(root, 'tests/path-parity.test.ts', T(''))
  write(root, 'tests/sim/v9-cassette-replay.test.ts', T(''))
  write(root, 'tests/sim/recall-default-on-replay.test.ts', T(''))
  for (let i = 0; i < FILLERS; i++) {
    const hub = i < 13 ? "import { hub } from '../src/hub.ts'\nvoid hub" : ''
    write(root, `tests/filler-${String(i).padStart(2, '0')}.test.ts`, T(hub))
  }
  return root
}

let machinery: ReadonlySet<string> | undefined
/**
 * `computeImpactedTests` with a fresh session per call (fixtures are edited between calls, so graphs and guard scans
 * are never reused) that shares one `gateMachineryFiles()` walk: it scans this read-only checkout, not the fixture,
 * and costs ~0.4s of CPU per uncached call (a fresh default session per call blew the gate's wall cap under load).
 */
export function impact(
  root: string,
  changed: readonly string[],
  opts: ImpactOptions = { env: {} },
): ImpactResult {
  const graphs = createImportGraphSession(
    r => repoGuardTests(r),
    () => (machinery ??= gateMachineryFiles()),
  )
  return computeImpactedTests(root, changed, { graphs, ...opts })
}

export function scoped(root: string, changed: string[]): ImpactResult {
  const r = impact(root, changed)
  assert.equal(r.mode, 'scoped', `expected scoped for ${changed.join(',')}: ${r.reason}`)
  return r
}

export const ALWAYS_ON = [
  'tests/kernel-parity-pin.test.ts',
  'tests/path-parity.test.ts',
  'tests/sim/recall-default-on-replay.test.ts',
  'tests/sim/v9-cassette-replay.test.ts',
]
