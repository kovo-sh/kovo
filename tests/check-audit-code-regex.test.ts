import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'

const SCRIPTS = resolve(import.meta.dirname, '../scripts')
const AUDIT = 'src/server/discovery/audit'
const BASELINE = 'scripts/audit-code-regex-baseline.json'

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-audit-code-regex-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return {
    write(path: string, source: string) {
      const file = join(root, path)
      mkdirSync(dirname(file), { recursive: true })
      writeFileSync(file, source)
    },
    baseline() {
      return readFileSync(join(root, BASELINE), 'utf8')
    },
    run(args: string[] = [], script = 'check-audit-code-regex.ts') {
      const result = spawnSync(process.execPath, [join(SCRIPTS, script), '--root', root, ...args], {
        encoding: 'utf8',
      })
      assert.ifError(result.error)
      return result
    },
  }
}

test('both CLIs reject new regex files and a tracked file that exceeds its allowance', t => {
  const repo = fixture(t)
  repo.write(BASELINE, JSON.stringify({ version: 1, files: { [`${AUDIT}/tracked.ts`]: 1 } }))
  repo.write(`${AUDIT}/tracked.ts`, 'export const patterns = [/first/, /second/]')
  repo.write(`${AUDIT}/nested/literal.ts`, 'export const pattern = /example/')
  repo.write(`${AUDIT}/nested/constructor.ts`, 'export const pattern = new RegExp("example")')
  repo.write(`${AUDIT}/nested/factory.ts`, 'export const pattern = RegExp("example")')

  for (const script of ['check-audit-code-regex.ts', 'check-boundaries-fast.ts']) {
    const result = repo.run([], script)
    assert.equal(result.status, 1, result.stderr)
    for (const file of ['literal', 'constructor', 'factory']) {
      assert.ok(
        result.stderr.includes(
          `${AUDIT}/nested/${file}.ts:1 [AUDIT-CODE-REGEX] untagged regex count rose 0 -> 1`,
        ),
        result.stderr,
      )
    }
    assert.ok(
      result.stderr.includes(
        `${AUDIT}/tracked.ts:1 [AUDIT-CODE-REGEX] untagged regex count rose 1 -> 2`,
      ),
      result.stderr,
    )
  }

  const before = repo.baseline()
  const update = repo.run(['--write-baseline'])
  assert.equal(update.status, 1, update.stderr)
  assert.equal(repo.baseline(), before)
})

test('a smaller count passes and --write-baseline drops zero-count files', t => {
  const repo = fixture(t)
  const tracked = `${AUDIT}/tracked.ts`
  const retired = `${AUDIT}/retired.ts`
  repo.write(tracked, 'export const patterns = [/first/, /second/]')
  repo.write(retired, 'export const pattern = /retired/')
  const bootstrap = repo.run(['--write-baseline'])
  assert.equal(bootstrap.status, 0, bootstrap.stderr)
  assert.deepEqual(JSON.parse(repo.baseline()), {
    version: 1,
    files: { [retired]: 1, [tracked]: 2 },
  })

  repo.write(tracked, 'export const pattern = /first/')
  repo.write(retired, 'export const pattern = "retired"')
  const check = repo.run()
  assert.equal(check.status, 0, check.stderr)
  assert.match(check.stdout, /2 file\(s\) below baseline/)

  const update = repo.run(['--write-baseline'])
  assert.equal(update.status, 0, update.stderr)
  assert.deepEqual(JSON.parse(repo.baseline()), { version: 1, files: { [tracked]: 1 } })
})

test('wire-syntax tags exempt literals and constructors, and test files are excluded', t => {
  const repo = fixture(t)
  repo.write(BASELINE, JSON.stringify({ version: 1, files: {} }))
  repo.write(
    `${AUDIT}/wire.ts`,
    `// @syntactic-regex: HTTP Content-Length decimal grammar
export const contentLength = /^[0-9]+$/
export const statusCode = (
  // @syntactic-regex: HTTP status-code grammar
  new RegExp('^[0-9]{3}$')
)
export const rate = 12 / 3
export const sample = "/looks-like-a-regex/"
`,
  )
  repo.write(`${AUDIT}/nested/sample.test.ts`, 'export const sample = /test-fixture/')
  repo.write(`${AUDIT}/nested/sample.spec.ts`, 'export const sample = new RegExp("spec-fixture")')

  const check = repo.run()
  assert.equal(check.status, 0, check.stderr)
  assert.match(check.stdout, /1 files, 0 untagged regexes/)
})

test('a tag must be a real adjacent comment with a reason and covers only one regex', t => {
  const repo = fixture(t)
  repo.write(BASELINE, JSON.stringify({ version: 1, files: {} }))
  repo.write(
    `${AUDIT}/tags.ts`,
    [
      '// @syntactic-regex: ',
      'export const empty = /empty/',
      'export const template = `text',
      '// @syntactic-regex: tag inside template text',
      '${ /template/ }`',
      '// @syntactic-regex: HTTP Content-Length decimal grammar',
      '',
      'export const detached = /detached/',
      '// @syntactic-regex: HTTP Content-Length decimal grammar',
      'export const patterns = [/^[0-9]+$/, /extra/]',
    ].join('\n'),
  )

  const check = repo.run()
  assert.equal(check.status, 1, check.stderr)
  assert.match(check.stderr, /tags\.ts:2 \[AUDIT-CODE-REGEX\] untagged regex count rose 0 -> 4/)
})

test('worker-gate registers the audit ratchet once, via check-boundaries-fast only', t => {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_BASE_REF: 'HEAD',
    KOVO_GATE_SLICED: '1',
  }
  delete env.KOVO_GATE_FIXTURE_REPO
  const listing = spawnSync('bash', [join(SCRIPTS, 'worker-gate.sh'), '--print-static-checks'], {
    cwd: resolve(SCRIPTS, '..'),
    encoding: 'utf8',
    env,
  })
  assert.equal(listing.status, 0, listing.stderr)
  const commands = listing.stdout.split('\n').filter(Boolean)
  assert.deepEqual(
    commands.filter(line => line.includes('check-audit-code-regex')),
    [],
  )
  assert.equal(commands.filter(line => line.includes('scripts/check-boundaries-fast.ts')).length, 1)

  const repo = fixture(t)
  repo.write(BASELINE, JSON.stringify({ version: 1, files: {} }))
  repo.write(`${AUDIT}/once.ts`, 'export const pattern = /once/')
  const result = repo.run([], 'check-boundaries-fast.ts')
  assert.equal(result.status, 1, result.stderr)
  assert.equal(result.stderr.split('[AUDIT-CODE-REGEX]').length - 1, 1, result.stderr)
})
