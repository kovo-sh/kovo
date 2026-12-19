import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const hook = 'scripts/lib/fast-test-shared-program-hook.mts'

test('a real batched Node worker shares the program and revalidates each filesystem input', t => {
  const fixture = mkdtempSync(join(tmpdir(), 'kovo-shared-cache-'))
  t.after(() => rmSync(fixture, { recursive: true, force: true }))
  mkdirSync(join(fixture, 'scripts/lib'), { recursive: true })
  for (const rel of [
    hook,
    'scripts/lib/fast-test-repo-snapshot.mts',
    'scripts/lib/static-program-cache.mts',
    'scripts/lib/static-typescript-hook.mts',
  ])
    copyFileSync(join(root, rel), join(fixture, rel))
  symlinkSync(join(root, 'node_modules'), join(fixture, 'node_modules'), 'dir')
  const write = (rel: string, data: string) => {
    mkdirSync(dirname(join(fixture, rel)), { recursive: true })
    writeFileSync(join(fixture, rel), data)
  }
  write('src/entry.ts', "import '../mutable/dependency.ts'; export const n = 1")
  write('mutable/dependency.ts', 'export const dependency = 1')
  write(
    'tests/program.mts',
    `
    import { createProgram } from 'typescript-v6'
    export const build = () => createProgram(['src/entry.ts'], { noLib: true, types: [] })
    export const initial = build()
  `,
  )
  write(
    'tests/a.test.ts',
    `
    import assert from 'node:assert/strict'
    import { test } from 'node:test'
    import { build, initial } from './program.mts'
    test('uses the cached program', () => assert.equal(build(), initial))
  `,
  )
  write(
    'tests/b.test.ts',
    `
    import assert from 'node:assert/strict'
    import { statSync, utimesSync, writeFileSync } from 'node:fs'
    import { resolve } from 'node:path'
    import { test } from 'node:test'
    import ts from 'typescript-v6'
    import { build, initial } from './program.mts'
    import { readRepoTreeSnapshot, sharedProgramCacheStats } from '../${hook}'
    test('shares across files and invalidates after edits', () => {
      assert.equal(build(), initial)
      assert.ok(sharedProgramCacheStats().programs.reused >= 2)
      const cwd = process.cwd()
      const snapshot = readRepoTreeSnapshot(cwd)
      const dir = resolve('src')
      const file = resolve(dir, 'entry.ts')
      const external = resolve('mutable/dependency.ts')
      const initialText = snapshot.readFile(file)
      const parse = (text: string) => ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
      assert.equal(parse(initialText), parse(initialText))
      const entries = snapshot.readDirectory(dir)
      assert.equal(snapshot.readDirectory(dir), entries)

      assert.match(snapshot.readFile(external), / = 1$/)
      writeFileSync(external, 'export const dependency = 2')
      assert.match(snapshot.readFile(external), / = 2$/)
      const withExternalEdit = build()
      assert.notEqual(withExternalEdit, initial)
      assert.match(withExternalEdit.getSourceFile(external)!.text, / = 2$/)
      assert.equal(build(), withExternalEdit)

      const { mtime, atime } = statSync(file)
      writeFileSync(file, initialText.replace('n = 1', 'n = 2'))
      utimesSync(file, atime, mtime)
      const edited = snapshot.readFile(file)
      assert.match(edited, /n = 2$/)
      assert.notEqual(parse(edited), parse(initialText))
      assert.equal(build().getSourceFile('src/entry.ts')!.text, edited)

      writeFileSync(resolve(dir, 'new.ts'), 'export {}')
      assert.deepEqual(snapshot.readDirectory(dir).map(e => e.name).sort(), ['entry.ts', 'new.ts'])

      writeFileSync(external, "import './new.ts'; export const dependency = 3")
      const missing = build()
      const added = resolve('mutable/new.ts')
      assert.equal(missing.getSourceFile(added), undefined)
      writeFileSync(added, 'export {}')
      assert.ok(build().getSourceFile(added))

      const options = { noLib: true, types: [] }
      const host = ts.createCompilerHost(options)
      let virtual = 'export const value = 1'
      host.readFile = () => virtual
      const buildVirtual = () => ts.createProgram(['src/entry.ts'], options, host)
      assert.equal(buildVirtual().getSourceFile('src/entry.ts')!.text, virtual)
      virtual = 'export const value = 2'
      assert.equal(buildVirtual().getSourceFile('src/entry.ts')!.text, virtual)
    })
  `,
  )

  const { NODE_TEST_CONTEXT: _parentTest, ...env } = process.env
  const result = spawnSync(
    process.execPath,
    [
      '--import',
      join(fixture, hook),
      '--test',
      '--test-concurrency=4',
      '--test-isolation=none',
      '--test-reporter=tap',
      'tests/a.test.ts',
      'tests/b.test.ts',
    ],
    { cwd: fixture, env, encoding: 'utf8', timeout: 30_000 },
  )
  assert.ifError(result.error)
  assert.equal(result.status, 0, result.stdout + result.stderr)
  assert.match(result.stdout, /# pass 2\b/)
})
