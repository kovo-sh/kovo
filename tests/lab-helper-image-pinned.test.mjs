/**
 * Kovo's own lab containers never depend on an image the user has, and a failure of one is never blamed on the lab file.
 * The fake-vendor image builds from the pinned digest whatever Docker has under `node:22-bookworm-slim`; a static check
 * keeps every image of the CLI pinned; and a failed helper is `fixBy: kovo` unless what the lab file gave it is wrong.
 * The engine is a fake; the compatibility layer and the static check run as real processes.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import test from 'node:test'
import { planBaseImages, stageBaseImages } from '../packages/cli/src/lab-base-images.mjs'
import { FILES_HERE } from '../packages/cli/src/lab-client-files.mjs'
import { GATE_IMAGE } from '../packages/cli/src/lab-egress.mjs'
import {
  EMULATE_CONTEXT,
  writeEmulateBuildContext,
} from '../packages/cli/src/lab-emulate-layer.mjs'
import { diagnoseFailedUp } from '../packages/cli/src/lab-up-failure.mjs'
import { failedUpAnswer } from './helpers/compose-answer.mjs'

const ROOT = resolve(import.meta.dirname, '..')
const OLD_TAG = 'node:22-bookworm-slim'
const PROJECT = 'kovo-lab-shop-0123abcd'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const sha = text => `sha256:${createHash('sha256').update(text).digest('hex')}`
const temp = t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-helper-image-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ---- What the helper image is built from ----

/** Stage the helper's base image on a Docker that has only an old image under the tag. */
async function stageHelper(t, pull) {
  const repo = join(temp(t), 'shop')
  assert.equal(writeEmulateBuildContext(join(repo, EMULATE_CONTEXT)).kind, 'written')
  const model = { services: { emulate: { build: { context: join(repo, EMULATE_CONTEXT) } } } }
  const plan = planBaseImages(model, { root: repo, hostRoot: repo, secrets: [] })
  const images = { [OLD_TAG]: sha('Node 22.12.0') }
  const calls = []
  const docker = async args => {
    calls.push(args)
    const ref = args.at(-1)
    if (args[0] === 'image')
      return ref in images
        ? ok(JSON.stringify({ Id: images[ref], Os: 'linux', Architecture: 'amd64' }))
        : no(`Error response from daemon: No such image: ${ref}`)
    if (args[0] === 'pull') return pull(ref, images)
    if (args[0] === 'version') return ok('linux/amd64\n')
    if (args[0] === 'save') {
      const dir = temp(t)
      writeFileSync(
        join(dir, 'index.json'),
        JSON.stringify({ manifests: [{ digest: images[ref] }] }),
      )
      execFileSync('tar', ['--format=ustar', '-cf', args[2], '-C', dir, 'index.json'])
      return ok()
    }
    return assert.fail(`unexpected docker ${args.join(' ')}`)
  }
  const where = { home: temp(t), project: PROJECT, plan, files: FILES_HERE }
  const staged = await stageBaseImages({ docker }, where)
  return { plan, staged, images, calls }
}

test('an old image under the tag is ignored: the helper is built from the digest and the tag is untouched', async t => {
  assert.match(GATE_IMAGE, /^node:22-bookworm-slim@sha256:[0-9a-f]{64}$/)
  const pinned = GATE_IMAGE.split('@')[1]
  const { plan, staged, images, calls } = await stageHelper(t, (ref, has) => {
    has[ref] = pinned
    return ok()
  })
  assert.deepEqual(plan.refs, [GATE_IMAGE])
  assert.equal(staged.kind, 'staged', JSON.stringify(staged))
  assert.deepEqual(JSON.parse(staged.override).services.emulate.build.additional_contexts, {
    [GATE_IMAGE]: `oci-layout://lab-images/${PROJECT}/0@${pinned}`,
  })
  assert.deepEqual(
    calls.filter(c => c[0] === 'pull'),
    [['pull', GATE_IMAGE]],
  )
  assert.ok(!calls.some(c => c.includes(OLD_TAG) || ['tag', 'rmi'].includes(c[0])))
  assert.equal(images[OLD_TAG], sha('Node 22.12.0'))
})

test("a failed download of the helper's base image does not send the user to a Dockerfile", async t => {
  const { staged } = await stageHelper(t, () => no('denied'))
  assert.equal(staged.kind, 'failed')
  assert.equal(staged.fixBy, 'kovo')
  assert.match(staged.reason, /the lab file is not wrong/)
  assert.doesNotMatch(staged.reason, /in the Dockerfile/)
})

// ---- The static check ----

const staticCheck = root => {
  const args = ['scripts/check-repo-invariants.mts', '--root', root, '--only', 'cli-images-pinned']
  const res = spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8' })
  return { code: res.status, said: res.stdout + res.stderr }
}

test('the static check passes on this tree and names the file and line of every unpinned image', t => {
  const clean = staticCheck(ROOT)
  assert.equal(clean.code, 0, clean.said)
  const root = temp(t)
  const write = (rel, lines) => {
    mkdirSync(join(root, rel, '..'), { recursive: true })
    writeFileSync(join(root, rel), lines.join('\n'))
  }
  const digest = `sha256:${'a'.repeat(64)}`
  write('packages/cli/src/a.mjs', [
    `const GOOD_IMAGE = 'node:22@${digest}'`, // pinned
    "const TOOL_IMAGE = 'busybox:1.36'",
    'const file = [`FROM ${GOOD_IMAGE}`,',
    "  'FROM debian:12-slim',",
    "  'COPY --from=build /a /b']",
    "const base = 'alpine'",
    'const service = { image: base }',
    "docker(['pull', 'redis'])",
    "docker(['run', '--rm', '--security-opt', 'label:disable', 'postgres:17', 'true'])",
    "const hint = 'use `image: nginx:1.29` in your lab file'",
  ])
  write('packages/cli/assets/docker-compose.yml', [
    'services:',
    '  a:',
    `    image: proxy:1@${digest}`,
    '  b:',
    '    image: proxy:1',
    '  kovo:',
    '    image: ghcr.io/kovo-sh/kovo:${KOVO_VERSION:-latest}',
  ])
  const { code, said } = staticCheck(root)
  assert.equal(code, 1)
  assert.deepEqual(
    [...said.matchAll(/(packages\S+:\d+): the image (\S+)/g)].map(m => [m[1], m[2]]),
    [
      ['packages/cli/src/a.mjs:2', 'busybox:1.36'],
      ['packages/cli/src/a.mjs:4', 'debian:12-slim'],
      ['packages/cli/src/a.mjs:6', 'alpine'],
      ['packages/cli/src/a.mjs:8', 'redis'],
      ['packages/cli/src/a.mjs:9', 'postgres:17'],
      ['packages/cli/assets/docker-compose.yml:5', 'proxy:1'],
    ],
  )
})

// ---- Who a failed helper container blames ----

const LAB_FILE = '.kovo/lab.compose.yml'

/** The install the update advice is for. */
const INSTALL = { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) }

/** Diagnose a failed `compose up` whose containers are `states` (`docker compose ps` rows) with `logs` by service. */
async function diagnose(
  t,
  {
    states,
    logs = {},
    stderr = 'container exited (1)',
    signIn = 'off',
    emulate = {},
    kovoPort = 8000,
  },
) {
  const root = temp(t)
  const context = join(root, 'shop', EMULATE_CONTEXT)
  const web = { image: 'app-a', ports: [{ target: 3000, published: '8080' }] }
  const model = {
    services: { web, emulate: { build: { context, dockerfile: 'Dockerfile' }, ...emulate } },
  }
  const failure = {
    ...{ attempt: 'boot', home: join(root, 'home'), repo: join(root, 'shop'), shown: LAB_FILE },
    model,
    override: '{}',
    lab: async args => {
      if (args.includes('ps')) return ok(states.map(s => JSON.stringify(s)).join('\n'))
      if (args.includes('logs')) return ok(logs[args.at(-1)] ?? '')
      return assert.fail(args.join(' '))
    },
    up: await failedUpAnswer(stderr, PROJECT, model),
    saved: null,
    waitedMs: null,
    boot: { project: PROJECT, before: { kind: 'known', rows: [] } },
    secrets: { lab: [], clerk: [], clerkFrom: '' },
    signIn: { kind: signIn },
    supabase: { kind: 'off' },
  }
  const why = await diagnoseFailedUp(INSTALL, { kovoPort, docker: async () => ok() }, failure)
  return { fixBy: why.fixBy, hint: why.hint, services: why.services.map(s => s.name) }
}
const up = (Service, extra = {}) => ({
  Service,
  State: 'running',
  Health: 'healthy',
  ExitCode: 0,
  ...extra,
})
const exited = (Service, ExitCode = 1) => ({ Service, State: 'exited', Health: '', ExitCode })

function blamesKovo({ fixBy, hint, services }, name) {
  assert.equal(fixBy, 'kovo', hint)
  assert.deepEqual(services, [name])
  assert.doesNotMatch(hint, /Fix |\.kovo\/lab/)
  assert.match(hint, /not a mistake in the lab file: change nothing there/)
}

/** What the real layer logs with `emulate` on PATH being `script`; `seed` null: no seed file. */
function layerLog(t, script, seed, { layerSource = undefined } = {}) {
  const dir = temp(t)
  const layer = join(dir, 'layer')
  cpSync(join(ROOT, 'packages', 'cli', 'assets', 'emulate-compat'), layer, { recursive: true })
  if (layerSource !== undefined) writeFileSync(join(layer, 'services', 'github.mjs'), layerSource)
  writeFileSync(join(dir, 'emulate.mjs'), script)
  const shim = join(dir, 'emulate')
  writeFileSync(shim, `#!/bin/sh\nexec "${process.execPath}" "${join(dir, 'emulate.mjs')}" "$@"\n`)
  chmodSync(shim, 0o755)
  if (seed !== null) writeFileSync(join(dir, 'seed.json'), seed)
  const args = [
    join(layer, 'layer.mjs'),
    'start',
    '--seed',
    join(dir, 'seed.json'),
    '--service',
    'github',
  ]
  const env = { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH}` }
  const res = spawnSync(process.execPath, args, { env, encoding: 'utf8' })
  assert.equal(res.status, 1, res.stderr)
  return res.stderr.replace(/^/gm, 'emulate-1  | ')
}
const SEED = JSON.stringify({
  github: { port: 4001, baseUrl: 'http://emulate:4001', strict_scopes: true, users: { alice: 1 } },
})
const OLD_NODE =
  "SyntaxError: The requested module 'module' does not provide an export named 'registerHooks'"
/** An Emulate that cannot run on this Node at all. */
const BROKEN = `throw new Error(${JSON.stringify(OLD_NODE)})`
/** An Emulate that runs, and exits on a seed with users that are not a list, as 0.15.0 does. */
const READS_SEED = `
import net from 'node:net'
const args = process.argv.slice(2)
if (args.includes('--seed')) { console.error('config.users is not iterable'); process.exit(1) }
net.createServer().listen(Number(args[args.indexOf('--port') + 1]), '127.0.0.1')
`

test("an Emulate that cannot run on its image is Kovo's to fix", async t => {
  const log = layerLog(t, BROKEN, SEED)
  assert.match(log, /registerHooks/)
  for (const state of [exited('emulate'), { ...exited('emulate'), State: 'restarting' }])
    blamesKovo(await diagnose(t, { states: [state], logs: { emulate: log } }), 'emulate')
})

test("a layer that does not load is Kovo's to fix, not the seed's", async t => {
  const log = layerLog(t, READS_SEED, SEED, {
    layerSource: "import { registerHooksX } from 'node:module'\n",
  })
  blamesKovo(await diagnose(t, { states: [exited('emulate')], logs: { emulate: log } }), 'emulate')
})

test('a bad seed is the lab file’s, with what is wrong in it', async t => {
  for (const [seed, why] of [
    [SEED, /the seed holds something Emulate cannot read/],
    ['{', /cannot read the seed/],
    [null, /cannot read the seed/],
    ['{"github":{}}', /the seed gives github no pinned port/],
  ]) {
    const log = layerLog(t, READS_SEED, seed)
    const { fixBy, hint } = await diagnose(t, {
      states: [exited('emulate')],
      logs: { emulate: log },
    })
    assert.equal(fixBy, 'compose_file', log)
    assert.match(hint, why)
    assert.match(hint, /\.kovo\/emulate\.config\.json/)
  }
})

test("a sidecar whose own healthcheck fails while it serves, or that is not Kovo's image, stays the lab file's", async t => {
  const serving =
    'emulate-1  | kovo-compat service=github listening=0.0.0.0:4001 emulate=127.0.0.1:9\n'
  const unhealthy = up('emulate', { Health: 'unhealthy' })
  const checked = await diagnose(t, { states: [unhealthy], logs: { emulate: serving } })
  assert.equal(checked.fixBy, 'compose_file')
  assert.match(checked.hint, /`healthcheck`/)
  blamesKovo(await diagnose(t, { states: [unhealthy] }), 'emulate')
  for (const emulate of [
    { entrypoint: ['npx', 'emulate'] },
    { build: undefined, image: 'emulate' },
  ]) {
    const own = await diagnose(t, { states: [exited('emulate')], emulate })
    assert.equal(own.fixBy, 'compose_file')
    assert.match(own.hint, /using the log tails/)
  }
})

test("a gate, trust helper or mail catcher that fails is Kovo's to fix", async t => {
  const failures = [
    ['kovo-egress', exited('kovo-egress', 0)],
    ['kovo-egress', up('kovo-egress', { Health: 'unhealthy' })],
    ['kovo-egress', up('kovo-egress', { Health: 'starting' })],
    ['kovo-trust', exited('kovo-trust')],
    ['kovo-ext', exited('kovo-ext')],
  ]
  for (const [name, state] of failures)
    for (const signIn of ['off', 'on'])
      blamesKovo(await diagnose(t, { states: [state], logs: { [name]: OLD_NODE }, signIn }), name)
  const named = { 'kovo-ext': '"path": ["signIn", "accounts", 0, "email"]' }
  const bad = await diagnose(t, { states: [exited('kovo-ext')], logs: named, signIn: 'on' })
  assert.equal(bad.fixBy, 'compose_file')
  assert.match(bad.hint, /`signIn` in \.kovo\/lab\.json/)
})

test("healthy helpers leave a failed app with the lab file's diagnosis", async t => {
  const helpers = [up('kovo-egress'), exited('kovo-trust', 0), up('kovo-ext'), up('emulate')]
  const { fixBy, hint } = await diagnose(t, { states: [...helpers, exited('web')] })
  assert.equal(fixBy, 'compose_file')
  assert.match(hint, /^The lab did not start: .*Fix \.kovo\/lab\.compose\.yml using the log tails/)
})

test('a published lab port Docker cannot open is the lab file’s; any other refusal of the gate is Kovo’s', async t => {
  const refused = error =>
    ` Container ${PROJECT}-kovo-egress-1 Starting\nError response from daemon: ${error}`
  const taken = 'Bind for 127.0.0.1:8080 failed: port is already allocated'
  const port = await diagnose(t, { states: [], stderr: refused(taken) })
  assert.equal(port.fixBy, 'compose_file')
  assert.match(port.hint, /web publishes port 8080 in \.kovo\/lab\.compose\.yml/)
  assert.doesNotMatch(port.hint, /Kovo itself/)
  const kovos = await diagnose(t, { states: [], stderr: refused(taken), kovoPort: 8080 })
  assert.equal(kovos.fixBy, 'compose_file')
  assert.match(kovos.hint, /web publishes port 8080 in .*, and Kovo itself has that port/)
  assert.match(kovos.hint, /Publish another one there, such as 18080, /)
  assert.doesNotMatch(kovos.hint, /stop what uses/)
  const other = await diagnose(t, {
    states: [],
    stderr: refused('Bind for 127.0.0.1:18080 failed'),
  })
  assert.equal(other.fixBy, 'kovo')
})
