/**
 * Fixes from a Fedora VM run of the install guide (fakes and temp dirs only: no Docker, network or real home):
 *   - Kovo's rootless engine is ready only when `docker buildx version` runs through Kovo's client; setup reinstalls a
 *     missing or broken plugin, and the Kovo VM's client tools count as installed only with a working buildx
 *   - `kovo lab boot` in a plain folder (no git) with `.kovo/lab.json` boots that folder, and the message names it
 *   - retry prose ("retry `kovo lab boot --json`") carries the same `--repo` as the remediation commands (one helper)
 *   - a native engine reports the lab ports it publishes on this computer, never an empty list
 *   - the remote dashboard forward never names an address behind NAT
 *   - the install guide reads the text from `data.message` and links troubleshooting by absolute URL
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = file => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', file)).href)
const linux = await load('runtime/linux.mjs')
const state = await load('setup-state.mjs')
const labVm = await load('lab-vm.mjs')
const ready = await load('setup-ready.mjs')
const labRepo = await load('lab-repo.mjs')

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const enoent = () => Object.assign(new Error('absent'), { code: 'ENOENT' })

// ---- buildx: readiness, setup repair and the Kovo VM client tools ----

/**
 * A host whose only Docker is Kovo's rootless engine (running), with compose, and a buildx plugin that runs only
 * once `buildxOk()` says so. Installing the plugin writes the fake bytes and flips it to working.
 */
function rootlessHost(t, { buildxRunsAfterInstall = true } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-fedora-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const p = linux.linuxPaths(home)
  const config = `DOCKER_CONFIG=${p.root}`
  const files = new Set([p.docker, p.compose, p.buildx, p.manifest])
  const plugin = new TextEncoder().encode('fake buildx plugin')
  const pins = {
    x86_64: { ...linux.PINS.x86_64, buildx: createHash('sha256').update(plugin).digest('hex') },
  }
  let buildxOk = false
  const fetched = []
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: join(home, 'xdg') },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    fetch: async url => {
      fetched.push(url)
      return { ok: true, status: 200, arrayBuffer: async () => plugin.buffer.slice(0) }
    },
    fs: {
      access: async path => {
        if (!files.has(path)) throw enoent()
      },
      readFile: async () => {
        throw enoent()
      },
      readdir: async () => {
        throw enoent()
      },
      mkdir: async () => {},
      writeFile: async path => {
        files.add(path)
        if (path === p.buildx && buildxRunsAfterInstall) buildxOk = true
      },
      chmod: async () => {},
      rm: async () => {},
    },
    exec: async (cmd, args) => {
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'dev\n')
      if (cmd === 'docker' || cmd === 'podman')
        return { code: 127, stdout: '', stderr: 'not found' }
      if (cmd === 'env' && args[0] === config && args[1] === p.docker) {
        if (args[2] === 'buildx')
          return buildxOk
            ? ok('github.com/docker/buildx v0.39.1\n')
            : {
                code: 1,
                stdout: '',
                stderr: "docker: unknown command: docker buildx\n\nRun 'docker --help'\n",
              }
        return ok('29.10.2\n')
      }
      return { code: 1, stdout: '', stderr: `unexpected ${cmd}` }
    },
  }
  return { ctx, p, pins, fetched }
}

test('linux runtime: a Kovo engine whose buildx plugin does not run is not ready, and setup reinstalls the plugin', async t => {
  const { ctx, p, pins, fetched } = rootlessHost(t)
  const runtime = linux.createLinuxRuntime(pins)
  const found = await runtime.detect(ctx)
  assert.equal(found.kind, 'missing', JSON.stringify(found))
  assert.match(found.plan, /reinstall docker buildx v0\.39\.1/)
  assert.equal(
    (await runtime.ensureRunning(ctx)).kind,
    'missing',
    'stack commands see the same readiness',
  )

  const installed = await runtime.install(ctx)
  assert.equal(installed.kind, 'ready', JSON.stringify(installed))
  assert.equal(installed.engine, 'kovo-rootless-docker')
  assert.deepEqual(fetched, [
    'https://github.com/docker/buildx/releases/download/v0.39.1/buildx-v0.39.1.linux-amd64',
  ])
  assert.deepEqual(installed.dockerArgv(['buildx', 'version']), [
    'env',
    `DOCKER_CONFIG=${p.root}`,
    p.docker,
    'buildx',
    'version',
  ])
  assert.equal((await runtime.detect(ctx)).kind, 'ready', 'the repaired engine is ready')
})

test('linux runtime: a buildx plugin that still fails after the reinstall blocks setup instead of reporting ready', async t => {
  const { ctx, pins } = rootlessHost(t, { buildxRunsAfterInstall: false })
  const installed = await linux.createLinuxRuntime(pins).install(ctx)
  assert.equal(installed.kind, 'blocked', JSON.stringify(installed))
  assert.match(installed.reason, /`docker buildx version` still fails/)
  assert.deepEqual(installed.remediation, [
    { title: 'Re-run setup to repair the sandbox', command: 'kovo setup --json' },
  ])
})

test('Kovo VM client tools count as installed only when buildx runs through the managed client', async t => {
  const { ctx } = rootlessHost(t)
  assert.equal(await linux.clientsInstalled(ctx), false, 'the plugin file exists but does not run')
})

// ---- lab boot: which folder, and retry prose ----

test('lab boot in a plain folder (no git) with .kovo/lab.json boots that folder, names it, and keeps --repo', async t => {
  const h = harness(t)
  const app = join(h.repo, '..', 'app-a')
  mkdirSync(join(app, '.git'), { recursive: true })
  const plain = join(h.repo, '..', 'plain-folder')
  mkdirSync(join(plain, '.kovo'), { recursive: true })
  writeFileSync(join(plain, '.kovo', 'lab.json'), '{}\n')
  const s = state.initialSetupState(0)
  s.app = { kind: 'repo', path: app }
  state.saveSetupState(h.home, s)
  const booted = []
  const labBoot = async (_ctx, input) => {
    booted.push(input.repo)
    return {
      kind: 'failed',
      stage: 'build',
      fixBy: 'kovo',
      services: [],
      hint: 'Kovo could not pull the base image node:22.',
      blockedHosts: [],
      baseImageRegistries: [],
    }
  }
  const out = await h.cli(['lab', 'boot', '--json'], { cwd: plain, setup: { labBoot } })
  assert.deepEqual(booted, [plain])
  assert.deepEqual(out.data.labRepo, { source: 'cwd', path: plain })
  assert.equal(
    out.data.message,
    `Kovo could not pull the base image node:22. Lab folder: ${plain}.`,
  )
  const commands = out.envelope.remediation
    .map(r => r.command)
    .filter(c => c?.startsWith('kovo lab '))
  assert.ok(commands.length > 0)
  for (const c of commands) assert.ok(c.startsWith(`kovo lab boot --repo ${plain} `), c)
})

test('retry prose names the same --repo as the remediation command, through one helper', () => {
  const sent = []
  const plainEmit = (status, message, data, fixes) => sent.push({ status, message, data, fixes })
  const lab = {
    ...{ kind: 'cwd', repo: '/work/app b', selectedRepo: '/work/app-a', platform: 'linux' },
    labFile: null,
  }
  labRepo.labScopedEmit(plainEmit, lab)(
    'lab_boot_failed',
    'Show the user this message, then retry `kovo lab boot --json`; or run `kovo lab down --json` first.',
    {},
    [{ text: 'Then `kovo lab boot --json` again', command: 'kovo lab boot --json' }],
  )
  const [{ message, fixes }] = sent
  assert.equal(
    message,
    "Show the user this message, then retry `kovo lab boot --repo '/work/app b' --json`; or run " +
      "`kovo lab down --repo '/work/app b' --json` first. Lab folder: /work/app b.",
  )
  assert.deepEqual(fixes, [
    {
      text: "Then `kovo lab boot --repo '/work/app b' --json` again",
      command: "kovo lab boot --repo '/work/app b' --json",
    },
  ])
  // The setup app is what a bare call resolves to: prose and commands stay without --repo.
  sent.length = 0
  labRepo.labScopedEmit(plainEmit, { ...lab, repo: '/work/app-a' })(
    'ok',
    'Retry `kovo lab boot --json`.',
    {},
    [],
  )
  assert.equal(sent[0].message, 'Retry `kovo lab boot --json`. Lab folder: /work/app-a.')
})

// ---- hostPorts on a native engine ----

test('a native engine reports the lab ports it publishes on this computer, never an empty list', async () => {
  const calls = []
  const docker = async args => {
    calls.push(args.join(' '))
    if (args[0] === 'ps') return ok('c1\nc2\n')
    if (args[0] === 'inspect')
      return ok(
        JSON.stringify([
          {
            NetworkSettings: {
              Ports: { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }], '53/udp': null },
            },
          },
          {
            NetworkSettings: {
              Ports: { '5432/tcp': null, '8025/tcp': [{ HostIp: '0.0.0.0', HostPort: '18025' }] },
            },
          },
        ]),
      )
    return { code: 1, stdout: '', stderr: 'unexpected' }
  }
  const published = await labVm.nativePublishedPorts(docker, 'kovo-lab-app-a')
  assert.deepEqual(published, {
    kind: 'ports',
    ports: [
      { kind: 'published', port: 18025, url: 'http://127.0.0.1:18025' },
      { kind: 'published', port: 18080, url: 'http://127.0.0.1:18080' },
    ],
  })
  assert.ok(!calls.some(c => c.includes('relay')), 'no relays on a native engine')
})

// ---- remote dashboard forward ----

test('the forward command never names an address behind NAT (SSH in through the default gateway)', () => {
  const env = { SSH_CONNECTION: '10.0.2.2 51000 10.0.2.15 22' }
  const nat = ready.sshForwardCommand(env, 'dev', '8000', ['10.0.2.2'])
  assert.deepEqual(nat, {
    kind: 'behind_nat',
    command: 'ssh -N -L 8000:127.0.0.1:8000 dev@<your-ssh-host>',
    insideHost: '10.0.2.15',
  })
  // A LAN client (not the gateway) dialed the server's own address.
  const lan = ready.sshForwardCommand(
    { SSH_CONNECTION: '192.168.1.9 51000 192.168.1.20 22' },
    'dev',
    '8000',
    ['192.168.1.1'],
  )
  assert.equal(lan.command, 'ssh -N -L 8000:127.0.0.1:8000 dev@192.168.1.20')
})

// ---- install guide ----

test('the install guide reads the text from data.message and names troubleshooting by its command', () => {
  const guide = readFileSync(join(ROOT, 'docs', 'llms-install', 'guide.md'), 'utf8')
  const bare = guide
    .split('\n')
    .filter(line => /(?<!data\.)`message`/.test(line) && !line.includes('no top-level'))
  assert.deepEqual(bare, [], 'every envelope text reference is data.message')
  assert.doesNotMatch(guide, /troubleshooting page/, 'every troubleshooting reference is a command')
  assert.match(guide, /`kovo guide troubleshooting`/)
  assert.match(guide, /model_credit_below_cap/)
})
