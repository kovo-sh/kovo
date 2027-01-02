/**
 * `lab-boot.mjs` boots a lab, and four siblings hold its parts: what a boot shares and reports, its build phase, the copy of the
 * code into the Kovo server, and how the engine and Kovo reach the lab. Each part runs here over fakes (no Docker, no network),
 * and no part imports the entry point back.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { givenInput } from './helpers/given-input.mjs'

const boot: any = await import('../packages/cli/src/lab-boot.mjs' as string)
const build: any = await import('../packages/cli/src/lab-boot-build.mjs' as string)
const reach: any = await import('../packages/cli/src/lab-boot-reach.mjs' as string)
const result: any = await import('../packages/cli/src/lab-boot-result.mjs' as string)
const copy: any = await import('../packages/cli/src/lab-server-copy.mjs' as string)
const SRC = resolve(import.meta.dirname, '../packages/cli/src')
const PROJECT = '00000000-0000-4000-8000-0000000000c1'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const bad = (stderr: string) => ({ code: 1, stdout: '', stderr })

/** An app folder that is no git repo, and the home of its lab. */
function app(t: TestContext, name = 'app-a') {
  const root = mkdtempSync(join(tmpdir(), 'kovo-boot-modules-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, name)
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, 'main.js'), 'app')
  return { repo, home: join(root, 'home') }
}

test('the entry point hands out the very functions of its parts, and no part imports it back', () => {
  assert.equal(boot.engineJoin, reach.engineJoin)
  assert.equal(boot.unreachableHint, reach.unreachableHint)
  for (const part of ['lab-boot-build', 'lab-boot-reach', 'lab-boot-result', 'lab-server-copy'])
    assert.doesNotMatch(readFileSync(join(SRC, `${part}.mjs`), 'utf8'), /'\.\/lab-boot\.mjs'/, part)
})

test('a repo path is joined the way the engine writes paths', () => {
  assert.equal(reach.engineJoin('/srv/app', ['.kovo', '.env']), '/srv/app/.kovo/.env')
  assert.equal(reach.engineJoin('C:\\app', ['.kovo', '.env']), 'C:\\app\\.kovo\\.env')
})

test('an unreachable app is the lab file’s fault only when its name leads to the app', () => {
  const what = { origin: 'http://a:3000', service: 'web', port: 3000, reason: 'x', retry: 'retry' }
  const alias = 'a'
  const at = (diagnosis: object) => reach.unreachableHint(diagnosis, what).fixBy
  assert.equal(at({ kind: 'resolves_to_app', alias, expected: '10.0.0.2' }), 'compose_file')
  assert.equal(
    at({ kind: 'resolves_elsewhere', alias, expected: '10.0.0.2', resolved: [] }),
    'kovo',
  )
  assert.equal(at({ kind: 'unknown', detail: 'no answer' }), 'compose_file')
  assert.throws(() => at({ kind: 'other' }), /unexpected reach diagnosis/)
})

test('a failed boot reports nothing it did not do', () => {
  assert.deepEqual(result.failed('start', 'kovo', [], 'why'), {
    ...{ kind: 'failed', stage: 'start', fixBy: 'kovo', services: [], hint: 'why', fixes: [] },
    ...{ blockedHosts: [], baseImageRegistries: [], credentialChecks: [] },
    buildHosts: { kind: 'not_built' },
  })
})

test('the copy in the server replaces the old one and belongs to the server user', async t => {
  const { repo } = app(t, '.my app')
  const calls: { line: string; input?: Buffer }[] = []
  const engine = (answer: (line: string) => object) => ({
    docker: async (args: string[], options?: Parameters<typeof givenInput>[0]) => {
      const line = args.join(' ')
      calls.push({ line, input: givenInput(options) })
      return answer(line)
    },
  })
  const ctx = { runner: async () => bad('not a git repository') }
  const run = (answer: (line: string) => object) =>
    copy.copyRepo(ctx, engine(answer), 'kovo1', repo, PROJECT)
  const dest = `/data/repos/${PROJECT}`

  assert.deepEqual(await run(() => ok('10001\n')), { kind: 'copied', files: 1 })
  assert.deepEqual(
    calls.map(c => c.line),
    [
      ...['exec kovo1 id -u', 'exec kovo1 id -g', `exec kovo1 rm -rf ${dest}`],
      ...[`exec kovo1 mkdir -p ${dest}/local`, `cp - kovo1:${dest}/local`],
    ],
  )
  assert.match(calls.at(-1)!.input!.toString('latin1'), /_my_app\/main\.js/)

  calls.length = 0
  assert.equal((await run(() => ok('root\n'))).kind, 'failed')
  assert.equal(calls.length, 2, 'nothing is deleted for a user id that is no number')
  const full = await run(line => (line.startsWith('cp') ? bad('disk full') : ok('1\n')))
  assert.deepEqual(full, {
    kind: 'failed',
    reason: 'Copying the code into Kovo failed: disk full',
  })
})

test('a lab with nothing to build starts no builder and leaves the caller’s report alone', async t => {
  const { repo, home } = app(t)
  const fail = (what: string) => () => assert.fail(what)
  const engine = { docker: fail('docker'), compose: fail('compose') }
  const files = {
    ...{ repoDir: repo, shown: '.kovo/lab.compose.yml', project: 'kovo-lab-app-a-000000000000' },
    ...{ git: fail('git'), prepared: { buildHosts: [] } },
  }
  const plan = {
    ...{ files, source: { kind: 'host', path: repo }, lab: fail('lab'), model: { services: {} } },
    baseImages: { kind: 'planned', refs: [], registries: [], uses: {} },
    ...{ builds: [], names: {}, sidecars: [], externalServices: [], faked: new Set() },
    ...{ fakedHosts: [], net: null, stage: fail('stage'), outOfMemory: fail('memory') },
  }
  const egress = { reports: [], registries: ['old'], buildHosts: { kind: 'not_built' } }
  const input = { engine, home, learnBuildHosts: false, onProgress: fail('progress') }
  const secrets = { lab: [], clerk: [], clerkFrom: '' }
  const built = await build.buildLab({ now: () => 0 }, input, plan, secrets, egress)
  assert.deepEqual(built, { kind: 'built' })
  assert.deepEqual(egress, { reports: [], registries: [], buildHosts: { kind: 'not_built' } })
})
