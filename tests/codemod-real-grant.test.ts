/**
 * `scripts/codemods/real-grant.mts` as a process, over a small repository on disk: it converts only a cast whose file still
 * type-checks, whose tests still pass and whose real grant answers as the copy did, and leaves every other file as it was.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const CODEMOD = join(REPO, 'scripts/codemods/real-grant.mts')

const HEAD = `import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Grant } from '../src/server/broker.ts'

const APP = 'https://app-a.example'
`
const FILES = {
  'tsconfig.json': JSON.stringify({
    compilerOptions: {
      ...{ target: 'ES2024', module: 'ESNext', moduleResolution: 'bundler', strict: true },
      ...{ allowImportingTsExtensions: true, noEmit: true, skipLibCheck: true, types: ['node'] },
    },
    include: ['src', 'tests'],
  }),
  'src/server/broker.ts': `export interface Grant {
  tier?: number
  canRead: (origin: string) => boolean
  audit: (kind: string) => void
}
`,
  'tests/helpers/real-grant.ts': `import type { TestContext } from 'node:test'
import type { Grant } from '../../src/server/broker.ts'
interface Setup {
  readonly origins: readonly [string, ...string[]]
  readonly environment?: 'local-lab' | 'public'
  readonly capabilityTier?: number
}
export function realGrant(t: Pick<TestContext, 'after'>, { origins, capabilityTier = 3 }: Setup) {
  let open = true
  t.after(() => void (open = false))
  const canRead = (origin: string) => open && origins.includes(origin)
  const grant: Grant = { tier: capabilityTier, canRead, audit: () => undefined }
  return { grant }
}
`,
  // Shared by the whole file and read through a helper: both become functions of the test context.
  'tests/shared.test.ts': `${HEAD}
const grant = {
  canRead: (o: string) => o === APP,
  audit: () => undefined,
  tier: 2,
} as unknown as Grant

const reads = (origin: string) => ({ grant }).grant.canRead(origin)

test('reads its app alone', () => {
  assert.equal(reads(APP), true)
  assert.equal(reads('https://app-b.example'), false)
  assert.equal(grant.tier, 2)
})
`,
  'tests/recorded.test.ts': `${HEAD}
test('keeps what it was told', () => {
  const told: string[] = []
  const grant = {
    canRead: (o: string) => o === APP,
    audit: (kind: string) => void told.push(kind),
  } as unknown as Grant
  const other = { canRead: (o: string) => o === APP, audit: () => undefined } as unknown as Grant
  assert.ok(other.canRead(APP))
  grant.audit('denied')
  assert.deepEqual(told, ['denied'])
})
`,
  'tests/differs.test.ts': `${HEAD}
test('passes whatever the grant answers', () => {
  const grant = { canRead: () => true, audit: () => undefined } as unknown as Grant
  grant.canRead(APP)
  grant.canRead('https://app-b.example')
  assert.ok(grant)
})
`,
  'tests/unused.test.ts': `${HEAD}
const never = () => ({ canRead: (o: string) => o === APP }) as unknown as Grant

test('never makes it', () => assert.equal(typeof never, 'function'))
`,
}
const TESTS = Object.keys(FILES).filter(name => name.endsWith('.test.ts'))

function repository(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-real-grant-codemod-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [name, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, name)), { recursive: true })
    writeFileSync(join(root, name), text)
  }
  symlinkSync(join(REPO, 'node_modules'), join(root, 'node_modules'))
  const run = async (...args: string[]) => {
    const argv = [CODEMOD, '--root', root, ...args]
    const { status, stdout, stderr } = await spawnAsync(t, process.execPath, argv, {
      ...{ cwd: root, signal: t.signal },
    })
    return { code: status, out: stdout + stderr }
  }
  const changed = () =>
    Object.entries(FILES).flatMap(([name, text]) =>
      readFileSync(join(root, name), 'utf8') === text ? [] : [name],
    )
  return { root, run, changed }
}

test('judges every cast, and writes only with --write and only what it proved', async t => {
  const { root, run, changed } = repository(t)
  const dry = await run(...TESTS)
  assert.equal(dry.code, 0, dry.out)
  assert.match(dry.out, /shared\.test\.ts:7 converted: .*origins: \[APP\], capabilityTier: 2/)
  assert.match(dry.out, /recorded\.test\.ts:9 skipped, needs an override: \n +audit: /)
  assert.match(dry.out, /recorded\.test\.ts:13 skipped, another cast of the file stays: /)
  assert.match(
    dry.out,
    /differs\.test\.ts:8 skipped, another answer: \n +canRead\("https:\/\/app-b\.example"\): copy true, real false/,
  )
  assert.match(dry.out, /unused\.test\.ts:7 skipped, no test without a browser reaches it/)
  assert.match(
    dry.out,
    /5 casts in 4 files, \d+ s \(dry run, nothing written\)\n(.*\n)*? +1 converted\n/,
  )
  assert.deepEqual(changed(), [])

  const written = await run('--write', ...TESTS)
  assert.equal(written.code, 0, written.out)
  assert.deepEqual(changed(), ['tests/shared.test.ts'])
  const text = readFileSync(join(root, 'tests/shared.test.ts'), 'utf8')
  assert.match(text, /const grant = \(t: TestContext\) =>\s+realGrant\(t, \{/)
  assert.match(text, /reads = \(t: TestContext, origin: string\) => \(\{ grant: grant\(t\) \}\)/)
  assert.match(text, /reads\(t, APP\)/)
  assert.doesNotMatch(text, /as unknown as|type \{ Grant \}/)
  assert.match((await run('tests/shared.test.ts')).out, /has no cast to Grant/)
})

test('runs nothing without a file, or with a name that is empty or missing', async t => {
  const { run } = repository(t)
  for (const args of [[], [''], ['tests/gone.test.ts'], ['tests/shared.test.ts', '']]) {
    const { code, out } = await run('--write', ...args)
    assert.equal(code, 2, out)
    assert.match(out, /usage: /)
  }
})
