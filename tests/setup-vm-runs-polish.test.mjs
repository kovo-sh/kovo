/**
 * Lab boot and setup edges seen while setting real apps up on fresh machines (hermetic: temp dirs and fakes, no Docker,
 * no network):
 *   - app services trust the lab CA without any `<NAME>_FILE` variable, which apps read as a Docker secret
 *   - a build that prints nothing new says for how long, whatever it builds
 *   - a boot `kovo lab down` cancelled is reported as cancelled, not as a Kovo failure
 *   - the no-KVM note is said once per decision, and the command that needs a new login never leads the remediation
 *   - `kovo upgrade` names the install the user has, and says when it is already the newest
 *   - setup never boots a lab on its own while its files are being written
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { X509Certificate } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { rootCertificates } from 'node:tls'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'
import { withCause } from './helpers/sign-in-cause.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = name => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', name)).href)
const ca = await load('lab-ca.mjs')
const { certDirNames } = await load('lab-ca-dir.mjs')
const egress = await load('lab-egress.mjs')
const progress = await load('lab-build-progress.mjs')
const jobs = await load('background-job.mjs')
const { labJobName } = await load('setup-jobs.mjs')
const { stopLabJob } = await load('lab-lock.mjs')
const { runtimeOutcome } = await load('setup-recovery.mjs')
const rootFixes = await load('runtime/linux-root-fixes.mjs')
const { cmdUpgrade } = await load('stack-upgrade.mjs')
const { signInObservationFix } = await load('persona-sign-in-observed.mjs')
const { createContext } = await load('util.mjs')

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-vm-runs-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const LAB_FILE = 'services:\n  web:\n    image: app-a\n'
/** Writes `<repo>/.kovo/<name>`, last changed `ageMs` ago (negative: in the future). */
function writeLabFile(repo, ageMs, name = 'lab.compose.yml') {
  const file = join(repo, '.kovo', name)
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, LAB_FILE)
  const at = new Date(Date.now() - ageMs)
  utimesSync(file, at, at)
}
const HOUR = 3_600_000

/** A harness whose lab job is one `kovo lab down` just stopped. */
async function cancelledBoot(h) {
  const name = labJobName(h.repo)
  jobs.publishJob(h.home, name, {
    schema: jobs.JOB_SCHEMA,
    kind: 'running',
    pid: process.pid,
    task: { kind: 'lab_boot', repo: h.repo, source: { kind: 'host', path: h.repo } },
    startedAt: Date.now(),
    progress: { label: 'building web', step: 3, total: 8 },
  })
  let dead = false
  const port = {
    now: Date.now,
    sleep: async () => {},
    kill: () => (dead = true),
    isAlive: () => !dead,
  }
  assert.equal((await stopLabJob(h.home, h.repo, port)).kind, 'stopped')
}

test('app services trust the lab CA with no *_FILE variable; SSL_CERT_DIR is an OpenSSL certificate directory', t => {
  const root = tempDir(t)
  const routes = [{ host: 'api.stripe.com', composeService: 'emulate' }]
  const transparent = ca.planTransparentMode(root, 'kovo-lab-app-a', routes, Date.now())
  const service = { networks: { default: null } }
  const model = {
    services: {
      web: service,
      emulate: {
        ...service,
        environment: {
          GRPC_DEFAULT_SSL_ROOTS_FILE_PATH: '/app/roots.pem',
          PHP_INI_SCAN_DIR: ':/app/$$php',
        },
      },
      // Compose has null for a variable without a value, and PHP reads no folder at all when it is empty.
      unset: { ...service, environment: { PHP_INI_SCAN_DIR: null } },
      none: { ...service, environment: { PHP_INI_SCAN_DIR: '' } },
    },
    networks: { default: { name: 'lab' } },
  }
  const net = {
    subnet: '172.30.9.0/24',
    gateway: '172.30.9.1',
    gate: '172.30.9.2',
    ipRange: '172.30.9.128/25',
  }
  const yaml = egress.egressOverride('{"services":{}}', model, [], { default: net }, transparent)
  const override = JSON.parse(yaml.replace(/!(?:reset|override) (\[[^\]]*\])/g, '$1'))
  for (const name of ['web', 'emulate']) {
    const env = override.services[name].environment
    assert.deepEqual(
      Object.keys(env).filter(key => key.endsWith('_FILE')),
      [],
      name,
    )
    assert.equal(env.NODE_EXTRA_CA_CERTS, '/etc/kovo/lab-ca.pem')
    assert.equal(env.REQUESTS_CA_BUNDLE, '/etc/kovo/ca-bundle.pem')
    assert.equal(env.CURL_CA_BUNDLE, '/etc/kovo/ca-bundle.pem')
    // `emulate` has its own for gRPC in the lab file, and keeps it.
    const own = name === 'emulate' ? undefined : '/etc/kovo/ca-bundle.pem'
    assert.equal(env.GRPC_DEFAULT_SSL_ROOTS_FILE_PATH, own, name)
    assert.equal(env.SSL_CERT_DIR, '/etc/kovo/certs')
  }
  const phpFolders = ['web', 'emulate', 'unset', 'none'].map(
    name => override.services[name].environment.PHP_INI_SCAN_DIR,
  )
  assert.deepEqual(phpFolders, [
    ':/etc/kovo/php',
    ':/app/$$php:/etc/kovo/php',
    ':/etc/kovo/php',
    '/etc/kovo/php',
  ])

  // The real script of the one-shot trust service, on temp dirs standing in for its mounts.
  const trust = override.services['kovo-trust']
  const at = path => join(root, 'mnt', path)
  for (const { source, target } of trust.configs) {
    mkdirSync(dirname(at(target)), { recursive: true })
    writeFileSync(at(target), override.configs[source].content)
  }
  for (const volume of trust.volumes) mkdirSync(at(volume.target), { recursive: true })
  const copies = JSON.parse(trust.environment.KOVO_TRUST_COPY).map(pair => pair.map(at))
  const split = JSON.parse(trust.environment.KOVO_TRUST_SPLIT)
  const env = {
    KOVO_TRUST_COPY: JSON.stringify(copies),
    KOVO_TRUST_SPLIT: JSON.stringify({
      ...split,
      from: at(split.from),
      dirs: split.dirs.map(at),
    }),
  }
  // Twice: a reboot replaces the read-only files of the boot before.
  for (const _boot of [1, 2]) {
    const run = spawnSync(process.execPath, trust.entrypoint.slice(1), { env, encoding: 'utf8' })
    assert.equal(run.status, 0, run.stderr)
  }
  const lab = new X509Certificate(transparent.caPem)
  const dir = at('/kovo/out/kovo-trust/certs')
  assert.equal(
    readFileSync(at('/kovo/out/kovo-trust/php/kovo.ini'), 'utf8'),
    'curl.cainfo = /etc/kovo/ca-bundle.pem\n',
  )
  const files = readdirSync(dir)
  assert.equal(files.length, transparent.bundlePem.match(/BEGIN CERTIFICATE/g).length)
  const [labName] = certDirNames(transparent.caPem)
  const found = new X509Certificate(readFileSync(join(dir, labName), 'utf8'))
  assert.equal(found.fingerprint256, lab.fingerprint256)
  assert.ok(new X509Certificate(transparent.leaves[0].cert).verify(found.publicKey))
})

test('certificate file names are the subject hashes OpenSSL looks up', () => {
  // ISRG Root X1's subject hash is 4042bcee, the name every distribution's /etc/ssl/certs has for it.
  const isrg = rootCertificates.find(pem =>
    /CN=ISRG Root X1$/.test(new X509Certificate(pem).subject),
  )
  assert.deepEqual(certDirNames(`${isrg}\n${isrg}\n`), ['4042bcee.0', '4042bcee.1'])
})

test('a build that prints nothing new says for how long and how to start over, whatever it builds', async () => {
  let now = 0
  let tick = () => {}
  const reports = []
  const every = (_ms, fn) => {
    tick = fn
    return () => {}
  }
  const options = {
    report: p => reports.push(p.label),
    base: { label: 'building web', step: 2, total: 5 },
    emulate: false,
    now: () => now,
    subject: { image: null, dockerfile: null, services: ['web'] },
    mask: line => line,
    every,
  }
  await progress.withBuildHeartbeat(options, async onLine => {
    onLine('#7 [builder 2/9] RUN pnpm install')
    now = 2 * 60_000
    onLine('#7 120.0 downloaded 1134/1135')
    tick()
    now = 16 * 60_000
    tick()
    onLine('#7 960.0 downloaded 1135/1135')
    tick()
  })
  const [, talking, stalled, again] = reports
  assert.doesNotMatch(talking, /no new build output/)
  assert.match(stalled, /16 min so far.*downloaded 1134\/1135; no new build output for 14 min/)
  assert.match(
    stalled,
    /installs can print nothing for several minutes, so waiting is right; only as a last resort, run `kovo lab down --json`, then boot again/,
  )
  assert.doesNotMatch(again, /no new build output/)
})

test('kovo lab boot after a cancelled boot says cancelled, blames nobody, and the call after boots', async t => {
  const h = harness(t)
  mkdirSync(join(h.repo, '.git'))
  mkdirSync(join(h.repo, '.kovo'))
  await cancelledBoot(h)
  const cancelled = await h.cli(['lab', 'boot', '--json'])
  assert.equal(cancelled.envelope.status, 'ok')
  assert.deepEqual(cancelled.data.job, { kind: 'cancelled' })
  assert.equal(cancelled.data.fixBy, undefined)
  assert.match(cancelled.data.message, /was stopped by `kovo lab down/)
  const [fix, ...rest] = cancelled.envelope.remediation
  assert.equal(fix.message, 'Boot the lab again')
  assert.match(fix.command, /^kovo lab boot .*--json$/)
  assert.deepEqual(rest, [])
  const booted = await h.cli(['lab', 'boot', '--json'])
  assert.match(booted.data.message, /The lab is healthy/)
})

test('kovo setup reports a cancelled boot as cancelled too, and offers the boot command', async t => {
  const h = harness(t)
  await cancelledBoot(h)
  const out = await h.cli(['setup', '--app-current', '--json'])
  assert.equal(out.envelope.status, 'ok')
  assert.deepEqual(out.data.job, { kind: 'cancelled' })
  assert.deepEqual(out.data.next, {
    kind: 'run',
    step: 'lab_boot',
    command: 'kovo lab boot --json',
  })
  assert.ok(!h.calls.includes('lab_boot'))
})

test('the no-KVM note is said by the call that decides, not by every call that keeps the decision', async t => {
  const h = harness(t)
  h.setup.probeKvm = async () => ({ kind: 'no_kvm', reason: 'have an admin run `usermod`.' })
  h.setup.runtime = () => ({
    install: async () => ({
      kind: 'needs_human',
      reason: 'The sandbox needs a one-time system change.',
      action: 'Run the script.',
      resumeCommand: 'kovo setup --json',
      later: [],
      script: { changes: [] },
    }),
  })
  const first = await h.cli(['setup', '--json'])
  assert.match(first.data.message, /^No usable KVM/)
  for (const _call of [1, 2]) {
    const again = await h.cli(['setup', '--json'])
    assert.match(again.data.message, /^The sandbox needs a one-time system change/)
  }
  // Asking for the VM again is a new decision, so its answer is said again.
  const asked = await h.cli(['setup', '--runtime', 'vm', '--json'])
  assert.match(asked.data.message, /^No usable KVM/)
})

test('the first sandbox remediation can run now; the one that needs a new login comes after it and says so', async t => {
  const homedir = tempDir(t)
  const denied = Object.assign(new Error('denied'), { code: 'EACCES' })
  const missing = Object.assign(new Error('missing'), { code: 'ENOENT' })
  const ctx = {
    homedir,
    env: {},
    log: () => {},
    fs: {
      readFile: async () => {
        throw missing
      },
      access: async () => {
        throw missing
      },
      open: async () => {
        throw denied
      },
      mkdir: async () => {},
      writeFile: async () => {},
    },
    exec: async (cmd, args) => ({
      code: cmd === 'id' || args.at(-1) === 'sudo' ? 0 : 1,
      stdout: cmd === 'id' ? (args[0] === '-u' ? '1000\n' : 'ana\n') : '',
      stderr: '',
    }),
  }
  const step = { change: 'enables lingering', undo: 'disable it', lines: ['true'] }
  const { fixes } = runtimeOutcome(await rootFixes.needsHuman(ctx, ['no user manager'], [step]))
  assert.equal(fixes.length, 2)
  assert.match(fixes[0].text, /^Run `sudo sh .*enable-sandbox\.sh/)
  assert.doesNotMatch(fixes[0].command, /--runtime vm/)
  assert.match(fixes[1].text, /^Instead of the script, only after an admin step and a new login: /)
  assert.equal(fixes[1].command, 'kovo setup --runtime vm --json')
})

test('kovo upgrade on a main install points at the main installer, and says when it is already the newest', async t => {
  const home = tempDir(t)
  const commit = 'a'.repeat(40)
  const source = {
    kind: 'installed',
    ref: 'main',
    commit,
    server: { kind: 'exact', imageTag: 'sha-aaaaaaa' },
    behind: null,
  }
  const upgrade = async answer => {
    let stdout = ''
    const asked = []
    const base = createContext({
      env: {},
      homedir: home,
      platform: 'linux',
      runner: async () => assert.fail('an upgrade of a git install starts no process'),
      request: async url => {
        asked.push(url)
        return answer
      },
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    const code = await cmdUpgrade(
      { ...base, installSource: () => source },
      { dir: home, json: true },
    )
    assert.deepEqual(asked, ['https://api.github.com/repos/kovo-sh/kovo/commits/main'])
    return { code, out: JSON.parse(stdout) }
  }
  const newer = await upgrade({ status: 200, text: 'b'.repeat(40) })
  assert.equal(newer.code, 4)
  assert.equal(newer.out.status, 'env_missing')
  const [fix] = newer.out.remediation
  assert.match(fix.command, /install\.sh \| KOVO_INSTALL_REF=main sh -s -- --no-setup$/)
  assert.match(fix.message, /to commit bbbbbbbbbbbb of main/)
  assert.match(fix.message, /kovo\/main\/install\/install\.sh \| KOVO_INSTALL_REF=main sh/)
  assert.doesNotMatch(fix.message, /llms-install/)

  const current = await upgrade({ status: 200, text: commit })
  assert.equal(current.code, 0)
  assert.match(current.out.data.message, /^Nothing to upgrade: .*commit aaaaaaaaaaaa of main/)
  assert.deepEqual(current.out.remediation, [])

  const unknown = await upgrade({ status: 403, text: 'rate limited' })
  assert.match(
    unknown.out.remediation[0].message,
    /^To upgrade, re-run the installer this Kovo came/,
  )
})

test('a sign-in Kovo itself blocked does not suggest upgrading the newest Kovo', () => {
  const observation = withCause({
    step: 'open_sign_in',
    url: 'http://web:3000/login',
    httpStatus: 200,
    inputs: null,
    errorResponses: [],
    blockedRequests: [{ resourceType: 'script', url: null, code: 'c', reason: 'r', needed: true }],
    providerControl: null,
  })
  const fix = update => signInObservationFix(observation, ['ada'], 'project-1', update)[0]
  const current = fix({ kind: 'current', what: 'commit aaaaaaaaaaaa of main' })
  assert.equal(current.command, null)
  assert.match(current.text, /already the newest.*--storage-state/)
  assert.equal(fix({ kind: 'available', what: 'x', command: 'y' }).command, 'y')
})

test('setup boots a finished lab file, but asks for kovo lab boot when one changed after setup started', async t => {
  const finished = harness(t)
  writeLabFile(finished.repo, HOUR)
  const booted = await finished.cli(['setup', '--app-current', '--json'])
  assert.equal(booted.data.complete, true)
  assert.ok(finished.calls.includes('lab_boot'))

  const writing = harness(t)
  writeLabFile(writing.repo, HOUR)
  // Another file of the lab is still being written.
  writeLabFile(writing.repo, -HOUR, 'seed.sql')
  const asked = await writing.cli(['setup', '--app-current', '--json'])
  assert.equal(asked.envelope.status, 'ok')
  assert.equal(asked.data.complete, false)
  assert.match(asked.data.message, /did not boot the lab on its own.*\.kovo\/seed\.sql/)
  assert.equal(asked.envelope.remediation[0].command, 'kovo lab boot --json')
  assert.ok(!writing.calls.includes('lab_boot'))
  // The explicit command boots it, and setup then finishes.
  const explicit = await writing.cli(['lab', 'boot', '--json'])
  assert.match(explicit.data.message, /The lab is healthy/)
  assert.equal((await writing.cli(['setup', '--json'])).data.complete, true)
})

test('after a reinstall removed the lab, setup boots it again only when its files did not change since', async t => {
  const h = harness(t)
  writeLabFile(h.repo, HOUR)
  assert.equal((await h.cli(['setup', '--app-current', '--json'])).data.complete, true)
  const boots = () => h.calls.filter(call => call === 'lab_boot').length
  assert.equal(boots(), 1)
  const setup = { labLive: async () => ({ kind: 'unrecorded' }) }
  writeLabFile(h.repo, -HOUR)
  const asked = await h.cli(['setup', '--json'], { setup })
  assert.equal(asked.envelope.status, 'ok')
  assert.equal(asked.data.complete, false)
  assert.deepEqual(asked.data.next, {
    kind: 'run',
    step: 'lab_boot',
    command: 'kovo lab boot --json',
  })
  assert.equal(boots(), 1)
  writeLabFile(h.repo, HOUR)
  assert.equal((await h.cli(['setup', '--json'], { setup })).data.complete, true)
  assert.equal(boots(), 2)
})
