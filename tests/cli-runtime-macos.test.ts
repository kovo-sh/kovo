/**
 * `@kovo-sh/cli` macOS sandbox runtime (`packages/cli/src/runtime/macos.mjs`), hermetic: a temp home dir, a fake
 * `exec` keyed by argv, and a fake `fetch`. No real Docker, Colima, network, or home directory is touched.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const mac: any = await import(pathToFileURL(join(PKG_DIR, 'src', 'runtime', 'macos.mjs')).href)

type Result = { code: number; stdout: string; stderr: string }
type Handler = (cmd: string, args: string[]) => Result | undefined
const ok = (stdout = ''): Result => ({ code: 0, stdout, stderr: '' })
const fail = (stderr = 'boom', code = 1): Result => ({ code, stdout: '', stderr })

function harness(handler: Handler, { fetchBodies = {} as Record<string, Buffer> } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-mac-rt-'))
  const calls: string[][] = []
  const logs: string[] = []
  const fetched: string[] = []
  const ctx = {
    homedir: () => home,
    env: { PATH: '/usr/bin:/bin' } as Record<string, string | undefined>,
    interactive: false,
    log: (line: string) => logs.push(line),
    fs: fsp,
    fetch: async (url: string) => {
      fetched.push(url)
      const body = fetchBodies[url]
      if (!body) return { ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) }
      return {
        ok: true,
        status: 200,
        arrayBuffer: async () => body.buffer.slice(body.byteOffset, body.byteOffset + body.length),
      }
    },
    exec: async (cmd: string, args: string[]) => {
      calls.push([cmd, ...args])
      return handler(cmd, args) ?? fail(`unexpected: ${cmd} ${args.join(' ')}`, 127)
    },
  }
  const cleanupDir = () => rmSync(home, { recursive: true, force: true })
  return { home, ctx, calls, logs, fetched, cleanupDir }
}

const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex')
const touch = (path: string) => {
  mkdirSync(join(path, '..'), { recursive: true })
  writeFileSync(path, '')
}

test('detect reuses a running Docker Desktop through the user docker CLI', async () => {
  const h = harness((cmd, args) => {
    if (cmd !== 'docker') return undefined
    if (args[0] === 'context') return fail('no context')
    const host = args[1]
    const desktop = `unix://${join(h.home, '.docker', 'run', 'docker.sock')}`
    if (host !== desktop) return fail('Cannot connect')
    if (args[2] === 'info') return ok('28.1.0\n')
    if (args[2] === 'compose') return ok('2.30.0\n')
    return undefined
  })
  try {
    touch(join(h.home, '.docker', 'run', 'docker.sock'))
    const res = await mac.detect(h.ctx)
    assert.equal(res.kind, 'ready')
    assert.equal(res.engine, 'Docker Desktop')
    const sock = join(h.home, '.docker', 'run', 'docker.sock')
    assert.equal(res.dockerHost, `unix://${sock}`)
    assert.deepEqual(res.composeArgv(['up', '-d']), [
      'docker',
      '--host',
      `unix://${sock}`,
      'compose',
      'up',
      '-d',
    ])
    assert.ok(!h.calls.some(c => c[0].includes('colima')), 'reuse must never start Colima')
  } finally {
    h.cleanupDir()
  }
})

test('detect prefers DOCKER_HOST over known sockets', async () => {
  const h = harness((cmd, args) => {
    if (args[0] === 'context') return fail()
    if (args[1] === 'unix:///custom.sock') return args[2] === 'info' ? ok('27.0.0') : ok('2.29.0')
    return fail()
  })
  try {
    h.ctx.env.DOCKER_HOST = 'unix:///custom.sock'
    const res = await mac.detect(h.ctx)
    assert.equal(res.kind, 'ready')
    assert.equal(res.engine, 'DOCKER_HOST')
  } finally {
    h.cleanupDir()
  }
})

test('detect on macOS 12 with no engine is blocked with Docker Desktop / OrbStack remediation', async () => {
  const h = harness((cmd, args) => {
    if (cmd === 'docker') return fail('command not found', 127)
    if (cmd === 'sw_vers') return ok('12.7.4\n')
    return undefined
  })
  try {
    const res = await mac.detect(h.ctx)
    assert.equal(res.kind, 'blocked')
    assert.match(res.reason, /macOS 12\.7\.4/)
    assert.match(res.reason, /Docker Desktop/)
    assert.match(res.reason, /OrbStack/)
    assert.equal(res.remediation[0].command, 'kovo setup --json')
    const inst = await mac.install(h.ctx)
    assert.equal(inst.kind, 'blocked')
    assert.equal(h.fetched.length, 0, 'nothing is downloaded on an unsupported macOS')
  } finally {
    h.cleanupDir()
  }
})

/** Fake asset table mirroring the real layouts, with bytes the test controls. */
function fakeAssets() {
  const bodies: Record<string, Buffer> = {}
  const mk = (id: string, layout: any, dest: (p: any) => string) => {
    const url = `https://example.invalid/${id}`
    bodies[url] = Buffer.from(`fake-${id}`)
    return { id, version: '1.0.0', url, sha256: sha(bodies[url]), layout, dest }
  }
  const arm64 = [
    mk('colima', { kind: 'raw', name: 'colima' }, p => p.bin),
    mk('lima', { kind: 'tar', stripComponents: 0 }, p => p.root),
    mk('docker', { kind: 'tar', stripComponents: 1 }, p => p.bin),
    mk('compose', { kind: 'raw', name: 'docker-compose' }, p => p.plugins),
  ]
  return { assets: { arm64, x86_64: [] }, bodies }
}

/** Fake macOS 14 arm64 host with no engine; `colimaStart` decides the VM boot outcome. */
function cleanMacHandler(getHome: () => string, colimaStart: () => Result): Handler {
  let started = false
  return (cmd, args) => {
    const home = getHome()
    const bin = join(home, '.kovo', 'runtime', 'mac', 'bin')
    const kovoSock = `unix://${join(home, '.colima', 'kovo', 'docker.sock')}`
    if (cmd === 'sw_vers') return ok('14.5\n')
    if (cmd === 'sysctl') return ok('1\n')
    if (cmd === 'tar') {
      const archive = args[1]
      const dest = args[3]
      if (archive.endsWith('lima.tgz')) touch(join(dest, 'bin', 'limactl'))
      if (archive.endsWith('docker.tgz')) touch(join(dest, 'docker'))
      return ok()
    }
    if (cmd === 'docker') return fail('command not found', 127)
    if (cmd === join(bin, 'colima')) {
      if (args[0] === 'version') return ok('colima version 1.0.0')
      if (args[0] === 'start') {
        const res = colimaStart()
        started = res.code === 0
        return res
      }
      if (args[0] === 'delete') return ok()
    }
    if (cmd === join(bin, 'limactl')) return ok('limactl version 1.0.0')
    if (cmd === join(bin, 'docker')) {
      if (args[0] === '--version') return ok('Docker version 1.0.0')
      const hostIdx = args.indexOf('--host')
      if (hostIdx === -1) return ok('1.0.0') // compose version via --config
      if (args[hostIdx + 1] !== kovoSock || !started) return fail('Cannot connect')
      return args[hostIdx + 2] === 'info' ? ok('29.0.0') : ok('1.0.0')
    }
    return undefined
  }
}

test('clean install on macOS 14 arm64 downloads verified binaries and starts the kovo Colima profile', async () => {
  const { assets, bodies } = fakeAssets()
  let home = ''
  const h = harness(
    cleanMacHandler(
      () => home,
      () => ok('INFO done'),
    ),
    { fetchBodies: bodies },
  )
  home = h.home
  try {
    const install = mac.makeInstall(assets)
    const res = await install(h.ctx)
    assert.equal(res.kind, 'ready', JSON.stringify(res))
    const root = join(h.home, '.kovo', 'runtime', 'mac')
    const sock = join(h.home, '.colima', 'kovo', 'docker.sock')
    assert.equal(res.dockerHost, `unix://${sock}`)
    assert.deepEqual(res.composeArgv(['ps']), [
      join(root, 'bin', 'docker'),
      '--config',
      join(root, 'docker-config'),
      '--host',
      `unix://${sock}`,
      'compose',
      'ps',
    ])
    assert.ok(existsSync(join(root, 'bin', 'colima')))
    assert.ok(existsSync(join(root, 'bin', 'limactl')), 'Lima keeps its bin/ prefix layout')
    assert.ok(existsSync(join(root, 'docker-config', 'cli-plugins', 'docker-compose')))
    const start = h.calls.find(c => c[1] === 'start')
    assert.deepEqual(start?.slice(1), [
      'start',
      '--profile',
      'kovo',
      '--vm-type',
      'vz',
      '--cpu',
      '2',
      '--memory',
      '4',
      '--disk',
      '30',
    ])
    assert.ok(
      h.logs.some(l => l.includes('sha256 ok')),
      'each verified download is logged',
    )

    // Rerun after success reuses the running VM without downloading again.
    h.fetched.length = 0
    touch(sock)
    const again = await install(h.ctx)
    assert.equal(again.kind, 'ready')
    assert.equal(h.fetched.length, 0)
  } finally {
    h.cleanupDir()
  }
})

test('a download with the wrong SHA-256 is rejected before anything is installed', async () => {
  const { assets, bodies } = fakeAssets()
  bodies[assets.arm64[0].url] = Buffer.from('tampered')
  let home = ''
  const h = harness(
    cleanMacHandler(
      () => home,
      () => ok(),
    ),
    { fetchBodies: bodies },
  )
  home = h.home
  try {
    const res = await mac.makeInstall(assets)(h.ctx)
    assert.equal(res.kind, 'blocked')
    assert.match(res.reason, /SHA-256/)
    assert.ok(!existsSync(join(h.home, '.kovo', 'runtime', 'mac', 'bin', 'colima')))
  } finally {
    h.cleanupDir()
  }
})

test('Colima start failure is blocked and surfaces the runtime log path and VM log', async () => {
  const { assets, bodies } = fakeAssets()
  let home = ''
  const h = harness(
    cleanMacHandler(
      () => home,
      () => fail('FATA[0042] error starting vm: vz driver failed'),
    ),
    {
      fetchBodies: bodies,
    },
  )
  home = h.home
  try {
    const res = await mac.makeInstall(assets)(h.ctx)
    assert.equal(res.kind, 'blocked')
    assert.match(res.reason, /vz driver failed/)
    assert.ok(res.reason.includes(join(h.home, '.kovo', 'logs', 'runtime.log')), res.reason)
    assert.ok(res.reason.includes(join(h.home, '.colima', '_lima', 'colima-kovo', 'ha.stderr.log')))
    assert.equal(res.remediation[0].command, 'kovo setup --json')
    assert.ok(
      h.logs.some(l => l.includes('vz driver failed')),
      'colima stderr is logged verbatim',
    )
  } finally {
    h.cleanupDir()
  }
})

test('a binary killed on launch is reported as a Gatekeeper block', async () => {
  const { assets, bodies } = fakeAssets()
  let home = ''
  const base = cleanMacHandler(
    () => home,
    () => ok(),
  )
  const h = harness(
    (cmd, args) =>
      cmd.endsWith('/colima') && args[0] === 'version' ? fail('', 137) : base(cmd, args),
    {
      fetchBodies: bodies,
    },
  )
  home = h.home
  try {
    const res = await mac.makeInstall(assets)(h.ctx)
    assert.equal(res.kind, 'blocked')
    assert.match(res.reason, /Gatekeeper/)
    assert.match(res.reason, /Privacy & Security/)
  } finally {
    h.cleanupDir()
  }
})

test('cleanup deletes the kovo Colima profile then removes only ~/.kovo/runtime/mac', async () => {
  let home = ''
  const h = harness(
    cleanMacHandler(
      () => home,
      () => ok(),
    ),
  )
  home = h.home
  try {
    const root = join(h.home, '.kovo', 'runtime', 'mac')
    touch(join(root, 'bin', 'colima'))
    touch(join(h.home, '.kovo', 'setup-state.json'))
    touch(join(h.home, '.colima', 'default', 'colima.yaml'))
    const res = await mac.cleanup(h.ctx)
    assert.equal(res.kind, 'removed')
    assert.deepEqual(h.calls.find(c => c[1] === 'delete')?.slice(1), [
      'delete',
      '--profile',
      'kovo',
      '-f',
    ])
    assert.ok(!existsSync(root))
    assert.ok(existsSync(join(h.home, '.kovo', 'setup-state.json')))
    assert.ok(
      existsSync(join(h.home, '.colima', 'default', 'colima.yaml')),
      "the user's own Colima profile is untouched",
    )
  } finally {
    h.cleanupDir()
  }
})

test('pinned assets cover both arches with official URLs and SHA-256 digests', () => {
  for (const arch of ['arm64', 'x86_64']) {
    const ids = mac.PINNED_ASSETS[arch].map((a: any) => a.id)
    assert.deepEqual(ids, ['colima', 'lima', 'docker', 'compose'])
    for (const a of mac.PINNED_ASSETS[arch]) {
      assert.match(a.sha256, /^[0-9a-f]{64}$/)
      assert.match(
        a.url,
        /^https:\/\/(github\.com\/(abiosoft|lima-vm|docker)\/|download\.docker\.com\/mac\/static\/stable\/)/,
      )
    }
  }
})

test('ensureRunning restarts the installed kovo Colima profile after a reboot without downloading', async () => {
  let home = ''
  const h = harness(
    cleanMacHandler(
      () => home,
      () => {
        touch(join(home, '.colima', 'kovo', 'docker.sock'))
        return ok()
      },
    ),
  )
  home = h.home
  try {
    const paths = mac.macPaths(h.ctx)
    for (const bin of [paths.colima, paths.docker, paths.compose]) touch(bin)
    const res = await mac.ensureRunning(h.ctx)
    assert.equal(res.kind, 'ready', JSON.stringify(res))
    assert.equal(res.engine, 'Kovo Colima profile')
    assert.deepEqual(h.calls.find(c => c[1] === 'start')?.slice(1), ['start', '--profile', 'kovo'])
    assert.equal(h.fetched.length, 0)
  } finally {
    h.cleanupDir()
  }
})

test('ensureRunning without an installed Colima only reports the install plan', async () => {
  let home = ''
  const h = harness(
    cleanMacHandler(
      () => home,
      () => ok(),
    ),
  )
  home = h.home
  try {
    const res = await mac.ensureRunning(h.ctx)
    assert.equal(res.kind, 'missing')
    assert.ok(!h.calls.some(c => c[1] === 'start'))
  } finally {
    h.cleanupDir()
  }
})
