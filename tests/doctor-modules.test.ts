/**
 * `doctor.mjs` runs the checks of `kovo doctor`, and three siblings hold its parts: the rules of the stack's sandbox, what the
 * engine says of itself, and the single checks. Each part runs here over fakes (no Docker, no network), and no part imports
 * the entry point back.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'

const doctor: any = await import('../packages/cli/src/doctor.mjs' as string)
const isolation: any = await import('../packages/cli/src/doctor-isolation.mjs' as string)
const engine: any = await import('../packages/cli/src/doctor-engine-profile.mjs' as string)
const checks: any = await import('../packages/cli/src/doctor-checks.mjs' as string)
const stack: any = await import('../packages/cli/src/stack-files.mjs' as string)
const SRC = resolve(import.meta.dirname, '../packages/cli/src')

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const bad = (stderr: string) => ({ code: 1, stdout: '', stderr })

function homeOf(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'kovo-doctor-modules-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

test('the entry point hands out the very exports of its parts, and no part imports it back', () => {
  for (const name of ['evaluateComposeIsolation', 'evaluateRuntimeIsolation'])
    assert.equal(doctor[name], isolation[name], name)
  assert.equal(doctor.localLabCheck, checks.localLabCheck)
  for (const part of ['isolation', 'engine-profile', 'checks'])
    assert.doesNotMatch(
      readFileSync(resolve(SRC, `doctor-${part}.mjs`), 'utf8'),
      /'\.\/doctor\.mjs'/,
      part,
    )
})

test('a running container that keeps every rule has no problem; one that breaks them names each', () => {
  const SecurityOpt = ['seccomp={}', 'no-new-privileges:true']
  const kovo = { id: 'k', inspected: { HostConfig: { SecurityOpt, CapDrop: ['ALL'] } } }
  const proxy = { id: 'p', inspected: { Config: { Env: ['EXEC=0'] } } }
  assert.deepEqual(isolation.evaluateRuntimeIsolation(kovo, proxy), [])
  const open = { id: 'k', inspected: { HostConfig: { Privileged: true } } }
  assert.deepEqual(isolation.evaluateRuntimeIsolation(open, { id: 'p', inspected: null }), [
    'running kovo container is privileged',
    'running kovo container has no seccomp profile',
    'running kovo container lacks no-new-privileges',
    'running kovo container does not drop ALL capabilities',
    'cannot inspect running docker-proxy container',
  ])
})

test('an engine with no local Unix socket is refused with its reason, and nothing connects to it', async t => {
  const profile = (DOCKER_HOST: string) => {
    const ctx = { env: { DOCKER_HOST }, platform: 'linux' }
    return engine.doctorRuntimeProfile(ctx, { home: homeOf(t) }, { dockerCtx: ctx })
  }
  const codes = []
  for (const host of ['docker-proxy:2375', '127.0.0.1:2375']) {
    const { status, code } = await profile(`tcp://${host}`)
    codes.push([status, code])
  }
  assert.deepEqual(codes, [
    ['refused', 'LAB_REQUIRES_HOST_DOCKER'],
    ['refused', 'PLAINTEXT_TCP_ENGINE'],
  ])
})

test('SELinux is named only for a running proxy that has its label on an engine with SELinux', () => {
  const profiled = (enabled: boolean) => ({ status: 'profiled', profile: { selinux: { enabled } } })
  const proxy = (SecurityOpt: string[] | null) => ({ HostConfig: { SecurityOpt } })
  const holds = engine.selinuxHoldsProxy
  assert.equal(holds(profiled(true), proxy(null)), true)
  assert.equal(holds(profiled(true), proxy(['label=disable'])), false)
  assert.equal(holds(profiled(false), proxy(null)), false)
  assert.equal(holds(profiled(true), null), false)
  assert.equal(holds({ status: 'timeout' }, proxy(null)), false)
})

test('the stack files are missing, whole, or edited', t => {
  const home = homeOf(t)
  const paths = stack.stackPaths(home)
  const row = () => {
    const { required, status, detail } = checks.stackFilesCheck(home, paths)
    return [required, status, detail]
  }
  assert.deepEqual(row(), [false, 'WARN', `not materialized in ${home}`])
  mkdirSync(join(home, 'docker'))
  writeFileSync(paths.compose, readFileSync(stack.BUNDLED_COMPOSE))
  assert.deepEqual(row(), [true, 'FAIL', `missing docker/chromium-seccomp.json in ${home}`])
  writeFileSync(paths.seccomp, readFileSync(stack.BUNDLED_SECCOMP))
  assert.equal(row()[1], 'PASS')
  writeFileSync(paths.compose, 'services: {}\n')
  assert.deepEqual(row(), [
    ...[true, 'WARN', "docker-compose.yml differ from this CLI's bundled copy"],
  ])
})

test('a buildx that does not run fails with the first line it said and the fix of its system', () => {
  const broken = bad("docker: 'buildx' is not a docker command.\nRun 'docker --help'")
  const row = checks.buildxCheck(broken, 'darwin', '2.29.1')
  assert.equal(row.status, 'FAIL')
  assert.equal(row.title, checks.TITLES.buildx)
  assert.equal(row.detail, "docker: 'buildx' is not a docker command.")
  assert.match(row.hint, /never ~\/\.docker/)
  assert.match(checks.buildxCheck(broken, 'linux', '2.29.1').hint, /install-buildx/)
  const works = ok('github.com/docker/buildx v0.30.1 abc\n')
  assert.equal(checks.buildxCheck(works, 'linux', '2.29.1').status, 'PASS')
})

test('a lost key has a row with the command for the reader, and none when nothing is wrong or the server does not say', async t => {
  const { initialSetupState, saveSetupState } = await import(
    '../packages/cli/src/setup-state.mjs' as string
  )
  const { encodePayload, serverFnId } = await import('../packages/cli/src/wire.mjs' as string)
  const user = homeOf(t)
  const home = join(user, '.kovo')
  const state = initialSetupState(0)
  const at = new Date(0).toISOString()
  for (const step of ['preflight', 'runtime', 'start', 'model_key'])
    state.steps[step] = { status: 'done', at, details: { profileId: 'm' } }
  saveSetupState(home, state)
  /** The rows when the server says `keyHealth` of the one key; null: it does not answer that question. */
  const rows = (keyHealth: object | null, flags = {}) => {
    const request = async (url: string) => {
      const isKeys = url.includes(serverFnId('listProviders'))
      if (isKeys && keyHealth === null) return { status: 404, headers: {}, text: 'no' }
      const result = [
        isKeys
          ? { id: 'p', name: 'OpenRouter', keyHealth }
          : { id: 'm', providerId: 'p', enabled: true },
      ]
      return { status: 200, headers: {}, text: JSON.stringify(encodePayload({ result }).t) }
    }
    const env = { KOVO_TOKEN: 'b'.repeat(64) }
    const ctx = { env, homedir: user, platform: 'linux', now: () => 0, err: () => {}, request }
    return checks.lostKeyCheck(ctx, home, flags, { ok: true })
  }
  for (const [keyHealth, said] of [
    [
      { state: 'unreadable', error: 'The saved API key is gone.' },
      'OpenRouter: The saved API key is gone.',
    ],
    [
      { state: 'rejected', error: 'HTTP 401', at: 1 },
      "OpenRouter refused Kovo's last call to the AI model: HTTP 401.",
    ],
  ] as const) {
    const [forAgent] = await rows(keyHealth, { json: true })
    assert.deepEqual([forAgent.status, forAgent.required, forAgent.detail], ['FAIL', true, said])
    assert.equal(forAgent.remediation[0].command, 'kovo setup --json')
    assert.match(forAgent.hint, /kovo setup --key-prompt`\.$/)
    const [forPerson] = await rows(keyHealth)
    assert.match(forPerson.remediation[0].command, /kovo setup --key-prompt$/)
    assert.match(forPerson.hint, /^Type a new key in a terminal: .*`kovo setup`\.$/)
  }
  for (const nothing of [{ state: 'ok' }, { state: 'no_credit', error: 'No money.', at: 1 }, null])
    assert.deepEqual(await rows(nothing), [])
})
