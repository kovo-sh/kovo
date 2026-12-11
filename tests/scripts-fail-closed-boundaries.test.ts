/**
 * Fail-closed script boundaries (S-P1-36 / S-P1-37):
 *   - a malformed persona JSON file is rejected without echoing any credential bytes (V8 embeds an input
 *     excerpt in `JSON.parse` SyntaxError messages), both in-process and through the real `scripts/cli.ts`;
 *   - `scripts/serve.ts` exits non-zero with a clear message when its port is taken (EADDRINUSE) instead of
 *     staying alive unbound / reporting success;
 *   - the org-in-a-box inspector never keys a scorecard counter on an event kind nothing emits (a vacuous 0).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import { PRODUCTION_NODE_FLAGS } from '../scripts/runtime-profile.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'https://app.persona-json.example'
const CANARY = 'zq9canary-4411-77aa'
// A bare (unquoted) value: V8's SyntaxError message quotes the surrounding input, i.e. the credential.
const MALFORMED = `{"authKind": "bearer", "secret": ${CANARY}}`

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeMalformedPersona(dir: string): string {
  const file = join(dir, 'owner.json')
  writeFileSync(file, MALFORMED, { mode: 0o600 })
  return file
}

test('malformed persona JSON is rejected without echoing the credential', t => {
  let raw = ''
  try {
    JSON.parse(MALFORMED)
  } catch (err) {
    raw = (err as Error).message
  }
  assert.ok(raw.includes(CANARY.slice(0, 6)), `fixture must reproduce the V8 excerpt leak: ${raw}`)

  const file = writeMalformedPersona(tempDir(t, 'kovo-persona-json-'))
  assert.throws(
    () => loadPersonaFile(`owner_a:${file}`, [ORIGIN], false),
    (err: Error) => {
      assert.match(err.message, /is not valid JSON\.$/)
      assert.equal(err.message.includes(CANARY.slice(0, 4)), false, err.message)
      return true
    },
  )
})

test('real cli.ts: malformed persona JSON exits 1 and stderr carries no credential bytes', t => {
  const file = writeMalformedPersona(tempDir(t, 'kovo-persona-cli-'))
  const res = spawnSync(
    process.execPath,
    [
      ...PRODUCTION_NODE_FLAGS,
      'scripts/cli.ts',
      'scan',
      '--origin',
      ORIGIN,
      '--persona',
      `owner_a:${file}`,
    ],
    { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 },
  )
  assert.equal(res.status, 1, res.stderr)
  assert.match(res.stderr, /Persona JSON file ".*owner\.json" is not valid JSON\./)
  assert.equal(`${res.stdout}${res.stderr}`.includes(CANARY.slice(0, 4)), false, res.stderr)
})

test('real serve.ts: a taken port (EADDRINUSE) exits 1 with a clear message', async t => {
  // serve.ts imports `../build/server/server.js`; run the real script through a symlinked farm with a stub
  // build so the test needs no production build (`--preserve-symlinks-main` keeps the farm-relative URL).
  const farm = tempDir(t, 'kovo-serve-listen-')
  mkdirSync(join(farm, 'scripts'))
  mkdirSync(join(farm, 'build', 'server'), { recursive: true })
  symlinkSync(join(REPO_ROOT, 'scripts', 'serve.ts'), join(farm, 'scripts', 'serve.ts'))
  for (const entry of ['scripts/lib', 'src', 'node_modules', 'package.json'])
    symlinkSync(join(REPO_ROOT, entry), join(farm, entry))
  writeFileSync(
    join(farm, 'build', 'server', 'server.js'),
    "export default { fetch: () => new Response('stub') }\nexport function initialize() {}\n",
  )

  const blocker = createServer()
  await new Promise<void>(done => blocker.listen(0, '127.0.0.1', done))
  t.after(() => {
    blocker.closeAllConnections()
    blocker.close()
  })
  const port = (blocker.address() as AddressInfo).port

  const res = spawnSync(
    process.execPath,
    ['--preserve-symlinks-main', ...PRODUCTION_NODE_FLAGS, 'scripts/serve.ts'],
    {
      cwd: farm,
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        PATH: process.env.PATH,
        HOME: farm,
        PORT: String(port),
        KOVO_LISTEN_HOST: '127.0.0.1',
        KOVO_STATE_DIR: join(farm, 'state'),
        KOVO_CACHE_DIR: join(farm, 'cache'),
      },
    },
  )
  assert.equal(res.error, undefined, 'serve.ts must exit on its own, never hang unbound')
  assert.equal(res.status, 1, res.stderr)
  assert.match(res.stderr, new RegExp(`Failed to listen on 127\\.0\\.0\\.1:${port}: EADDRINUSE`))
})

// Read-only kinds the inspector keeps on purpose although nothing emits them any more: a retired planner
// event read so a run that still packs source fails closed, and a pre-existing info-only field (ratchet down).
const RETIRED_READ_KINDS = new Set(['v9.option7.wb_plan', 'phase0.workspace_scope.resolved'])

test('org-driver scorecard counters only read event kinds production code emits', () => {
  const driver = readFileSync(join(REPO_ROOT, 'scripts', 'org-in-a-box', 'org-driver.mjs'), 'utf8')
  const kinds = [...new Set([...driver.matchAll(/byKind\('([^']+)'\)/g)].map(m => m[1]))]
  assert.ok(
    kinds.includes('planner.lifecycle_warning'),
    'the planner failure counter must stay wired',
  )
  const emitted = (kind: string) =>
    spawnSync('git', ['grep', '-qF', '-e', kind, '--', 'src', 'worker', ':!*.test.ts'], {
      cwd: REPO_ROOT,
    }).status === 0
  const dead = kinds.filter(kind => !RETIRED_READ_KINDS.has(kind) && !emitted(kind))
  assert.deepEqual(
    dead,
    [],
    `org-driver counts event kinds nothing emits (vacuous scorecard rows): ${dead}`,
  )
  for (const kind of RETIRED_READ_KINDS)
    assert.equal(emitted(kind), false, `${kind} is live again: drop it here`)
})
