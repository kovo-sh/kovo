/**
 * `kovo setup` preflight (`packages/cli/src/preflight.mjs`): OS gates and sandbox backend per platform, arch, RAM,
 * disk, Windows virtualization, proxy/CA hints (names only, never values), and reachability. Every probe is a fake.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const { preflight, windowsBuild, macosMajor, WINDOWS_VIRT_SCRIPT }: any = await import(
  pathToFileURL(join(PKG_DIR, 'src/preflight.mjs')).href
)

const GB = 1024 ** 3
type Exec = (
  cmd: string,
  args: string[],
) => Promise<{ code: number; stdout: string; stderr: string }>
const noExec: Exec = async cmd => {
  throw new Error(`unexpected exec ${cmd}`)
}
const okFetch = async () => ({ status: 200 })

function ctx(over: Record<string, unknown> = {}) {
  return {
    platform: 'linux',
    arch: 'x64',
    osRelease: '6.8.0',
    totalMemBytes: 16 * GB,
    kovoHome: '/fake/home/.kovo',
    env: {},
    exec: noExec,
    fetch: okFetch,
    statfs: async () => ({ bavail: 100 * GB, bsize: 1 }),
    timeoutMs: 50,
    ...over,
  }
}
const byId = (r: any, id: string) => r.checks.find((c: any) => c.id === id)
const winExec =
  (payload: unknown, code = 0): Exec =>
  async (cmd, args) => {
    assert.equal(cmd, 'powershell.exe')
    assert.equal(args.at(-1), WINDOWS_VIRT_SCRIPT)
    return { code, stdout: JSON.stringify(payload), stderr: '' }
  }

describe('version parsing', () => {
  test('windows build and macOS major', () => {
    assert.equal(windowsBuild('10.0.22631'), 22631)
    assert.equal(windowsBuild('weird'), null)
    assert.equal(macosMajor('14.5\n'), 14)
    assert.equal(macosMajor('11.7.10'), 11)
    assert.equal(macosMajor(''), null)
  })
})

describe('OS gates', () => {
  test('healthy Linux is ready on the docker backend', async () => {
    const r = await preflight(ctx())
    assert.equal(r.kind, 'ready')
    assert.equal(r.facts.backend, 'docker')
    assert.deepEqual(r.warnings, [])
  })

  test('macOS 13+ -> vz, 11-12 -> qemu warning, older -> blocked', async () => {
    const mac = (v: string) =>
      ctx({
        platform: 'darwin',
        osRelease: '23.0.0',
        exec: async () => ({ code: 0, stdout: `${v}\n`, stderr: '' }),
      })
    const vz = await preflight(mac('14.5'))
    assert.deepEqual([vz.kind, vz.facts.backend], ['ready', 'vz'])
    const q = await preflight(mac('12.7'))
    assert.deepEqual([q.kind, q.facts.backend, byId(q, 'os').kind], ['ready', 'qemu', 'warn'])
    const old = await preflight(mac('10.15.7'))
    assert.equal(old.kind, 'blocked')
    assert.match(old.reason, /macOS 11 or newer/)
    assert.ok(old.remediation.length > 0)
  })

  test('old Windows build is blocked; Windows 11 with virtualization is ready on wsl2', async () => {
    const old = await preflight(
      ctx({
        platform: 'win32',
        osRelease: '10.0.19044',
        exec: winExec({ firmware: [true], hypervisorPresent: false, vmPlatform: 2 }),
      }),
    )
    assert.equal(old.kind, 'blocked')
    assert.match(old.reason, /19045/)
    const w11 = await preflight(
      ctx({
        platform: 'win32',
        osRelease: '10.0.22631',
        exec: winExec({ firmware: true, hypervisorPresent: false, vmPlatform: 2 }),
      }),
    )
    assert.deepEqual([w11.kind, w11.facts.backend], ['ready', 'wsl2'])
    assert.deepEqual(w11.facts.windows, { virtualizationEnabled: true, vmPlatformEnabled: false })
  })

  test('unsupported platform and arch are blocked with plain-English reasons', async () => {
    const r = await preflight(ctx({ platform: 'freebsd', arch: 'ia32' }))
    assert.equal(r.kind, 'blocked')
    assert.deepEqual(r.blockers.map((b: any) => b.id).sort(), ['arch', 'os'])
  })
})

describe('Windows virtualization', () => {
  const win = (payload: unknown, code = 0) =>
    ctx({ platform: 'win32', osRelease: '10.0.19045', exec: winExec(payload, code) })

  test('firmware virtualization off and no hypervisor -> blocked with BIOS remediation', async () => {
    const r = await preflight(win({ firmware: [false], hypervisorPresent: false, vmPlatform: 2 }))
    assert.equal(r.kind, 'blocked')
    assert.match(r.remediation[0].text, /VT-x|AMD-V/)
  })

  test('a running hypervisor counts as enabled even though firmware reports False', async () => {
    const r = await preflight(win({ firmware: false, hypervisorPresent: true, vmPlatform: 1 }))
    assert.equal(r.kind, 'ready')
    assert.deepEqual(r.facts.windows, { virtualizationEnabled: true, vmPlatformEnabled: true })
  })

  test('a failed PowerShell probe is a warning, not a pass', async () => {
    const r = await preflight(win('garbage', 1))
    assert.equal(r.kind, 'ready')
    assert.equal(byId(r, 'virtualization').kind, 'warn')
    assert.deepEqual(r.facts.windows, { virtualizationEnabled: null, vmPlatformEnabled: null })
  })
})

describe('resources', () => {
  test('an 8 GB VM just under 8 GiB after firmware reads "8.0 GB RAM" without an under-8 GB warning', async () => {
    const vm = await preflight(ctx({ totalMemBytes: 8_583_323_648 }))
    assert.deepEqual([byId(vm, 'ram').kind, byId(vm, 'ram').summary], ['ok', '8.0 GB RAM'])
    assert.equal(byId(await preflight(ctx({ totalMemBytes: 7.9 * GB })), 'ram').kind, 'warn')
  })

  test('low RAM warns; low disk blocks; unmeasurable disk warns', async () => {
    const low = await preflight(
      ctx({ totalMemBytes: 4 * GB, statfs: async () => ({ bavail: 5n * BigInt(GB), bsize: 1n }) }),
    )
    assert.equal(byId(low, 'ram').kind, 'warn')
    assert.equal(low.kind, 'blocked')
    assert.deepEqual(
      low.blockers.map((b: any) => b.id),
      ['disk'],
    )
    assert.equal(low.facts.freeDiskBytes, 5 * GB)
    const unknown = await preflight(
      ctx({
        statfs: async () => {
          throw new Error('ENOENT')
        },
      }),
    )
    assert.deepEqual(
      [unknown.kind, byId(unknown, 'disk').kind, unknown.facts.freeDiskBytes],
      ['ready', 'warn', null],
    )
  })
})

describe('network', () => {
  test('proxy and CA hints report variable names only, never values', async () => {
    const secret = 'http://user:hunter2@proxy.corp:3128'
    const r = await preflight(
      ctx({ env: { HTTPS_PROXY: secret, NODE_EXTRA_CA_CERTS: '/etc/ca.pem' } }),
    )
    assert.deepEqual(r.facts.proxyVars, ['HTTPS_PROXY'])
    assert.deepEqual(r.facts.caVars, ['NODE_EXTRA_CA_CERTS'])
    assert.equal(byId(r, 'network_hints').kind, 'warn')
    assert.ok(!JSON.stringify(r).includes('hunter2'))
  })

  test('one unreachable host warns; TLS trust failures get a CA hint; all unreachable blocks as offline', async () => {
    const partial = await preflight(
      ctx({
        fetch: async (url: string) => {
          if (url.includes('ghcr.io'))
            throw Object.assign(new Error('fetch failed'), { cause: { code: 'ENOTFOUND' } })
          if (url.includes('openrouter'))
            throw Object.assign(new Error('fetch failed'), {
              cause: { code: 'SELF_SIGNED_CERT_IN_CHAIN' },
            })
          return { status: 200 }
        },
      }),
    )
    assert.equal(partial.kind, 'ready')
    assert.match(byId(partial, 'reach_ghcr.io').reason, /ENOTFOUND/)
    assert.match(byId(partial, 'reach_openrouter.ai').remediation[0].text, /NODE_EXTRA_CA_CERTS/)
    const offline = await preflight(
      ctx({
        fetch: async () => {
          throw new Error('fetch failed')
        },
      }),
    )
    assert.equal(offline.kind, 'blocked')
    assert.deepEqual(
      offline.blockers.map((b: any) => b.id),
      ['network'],
    )
  })

  test('a hung host times out via the abort signal', async () => {
    const hang = (_url: string, init: { signal: AbortSignal }) =>
      new Promise((_, reject) =>
        init.signal.addEventListener('abort', () => reject(new Error('aborted'))),
      )
    const r = await preflight(ctx({ fetch: hang, timeoutMs: 20 }))
    assert.equal(r.kind, 'blocked')
    assert.match(byId(r, 'reach_nodejs.org').reason, /timed out/)
  })
})
