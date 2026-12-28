/**
 * `scripts/check-prod-deps.ts` must follow the CLI's lazily imported command modules: `scripts/cli.ts`
 * loads each command with `await import('./lib/...')`, and those modules run in the production image.
 * Every case spawns the real gate against a small on-disk repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { preEnqueueStaticSpecs } from '../scripts/lib/pre-enqueue-static-ratchets.mts'

const GATE = fileURLToPath(new URL('../scripts/check-prod-deps.ts', import.meta.url))

const CLEAN_REPO: Readonly<Record<string, string>> = {
  'package.json': JSON.stringify({
    name: 'app-a',
    dependencies: { 'prod-pkg': '1.0.0' },
    devDependencies: { 'dev-pkg': '1.0.0' },
  }),
  'package-lock.json': JSON.stringify({
    packages: {
      'node_modules/prod-pkg': { version: '1.0.0' },
      'node_modules/dev-pkg': { version: '1.0.0', dev: true },
    },
  }),
  Dockerfile: [
    'FROM node:24 AS builder',
    'WORKDIR /app',
    'COPY . .',
    'FROM node:24 AS runtime',
    'WORKDIR /app',
    'COPY --from=builder /app/scripts ./scripts',
    '',
  ].join('\n'),
  'scripts/serve.ts': 'export {}\n',
  'scripts/cli.ts':
    "export async function main() {\n  return (await import('./lib/command.ts')).run()\n}\n",
  'scripts/lib/command.ts': "import { help } from './helper.ts'\nexport const run = () => help\n",
  'scripts/lib/helper.ts': "import value from 'prod-pkg'\nexport const help = value\n",
  'tools/extra.ts': 'export const extra = 1\n',
}

function runGate(
  t: TestContext,
  overrides: Readonly<Record<string, string>> = {},
  args: readonly string[] = [],
): { status: number | null; output: string } {
  const root = mkdtempSync(join(tmpdir(), 'kovo-prod-deps-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries({ ...CLEAN_REPO, ...overrides })) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const result = spawnSync(process.execPath, [GATE, '--root', root, ...args], { encoding: 'utf8' })
  return { status: result.status, output: `${result.stdout}${result.stderr}` }
}

test('clean twin: a lazily imported command with production-only imports passes and is scanned', t => {
  const { status, output } = runGate(t)
  assert.equal(status, 0, output)
  assert.match(output, /scanned 4 files .* 1 runtime packages/)
})

test('a dev-only package behind a lazily imported command fails the gate', t => {
  const { status, output } = runGate(t, {
    'scripts/lib/helper.ts': "import value from 'dev-pkg'\nexport const help = value\n",
  })
  assert.equal(status, 1, output)
  assert.match(output, /FAIL scripts\/lib\/helper\.ts:1 imports 'dev-pkg' \[dev-dependency\]/)
})

test('a file imported by a lazily imported command but not copied into the image fails the gate', t => {
  const { status, output } = runGate(t, {
    'scripts/lib/helper.ts':
      "import { extra } from '../../tools/extra.ts'\nexport const help = extra\n",
  })
  assert.equal(status, 1, output)
  assert.match(
    output,
    /FAIL Dockerfile \[not-copied\] tools\/extra\.ts \(imported by scripts\/lib\/helper\.ts:1\)/,
  )
})

test('a guarded dynamic import of a dev-only package inside a command stays optional', t => {
  const { status, output } = runGate(t, {
    'scripts/lib/helper.ts': "export const help = () => import('dev-pkg').catch(() => null)\n",
  })
  assert.equal(status, 0, output)
})

test("--no-build leaves out another tree's bundle in a reused checkout, and nothing else", t => {
  const stale = { 'build/server/server.js': "import 'dev-pkg'\n" }
  assert.equal(runGate(t, stale).status, 1, 'the gate scans the bundle')
  const sources = runGate(t, stale, ['--no-build'])
  assert.equal(sources.status, 0, sources.output)
  const missing = {
    'scripts/lib/helper.ts':
      "import { extra } from '../../tools/extra.ts'\nexport const help = extra\n",
  }
  assert.equal(runGate(t, missing, ['--no-build']).status, 1)
})

// 2026-12-28: a branch passed pre-enqueue and failed its first gate on two files the image did not copy.
test('pre-enqueue runs the runtime-image check, without the build a pool slot may hold', () => {
  const tsv = [
    'production dependency reachability\tnode\tscripts/check-prod-deps.ts',
    'provider secrets\tnode\tscripts/check-provider-secrets.mts',
    'layers\tnode\tscripts/check-layer-boundaries.ts',
  ].join('\n')
  const specs = preEnqueueStaticSpecs('/repo', 'main', () => ({
    ...{ pid: 1, output: [], stdout: `${tsv}\n`, stderr: '', status: 0, signal: null },
  }))
  assert.deepEqual(specs.kind === 'conclusive' && specs.value.map(x => [x.script, ...x.args]), [
    ['scripts/check-prod-deps.ts', '--no-build'],
    ['scripts/check-layer-boundaries.ts'],
  ])
})
