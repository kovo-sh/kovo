/**
 * A scripted rootless `podman` on a `PATH` of its own (`$0`, no Podman): `network inspect` prints a document, and
 * `unshare --rootless-netns` runs the real command it is given, whose `os.networkInterfaces()` and `/proc/net/route` are
 * those of a scripted namespace. Every start is logged with its environment, and so are a `SIGTERM` and the command's own exit.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { scratch } from './scripted-qemu.ts'

export const NETWORK_ID = '0123456789ab'.padEnd(64, 'f')
export const BRIDGE_MAC = 'd6:5e:f2:e8:11:a4'

export interface Address {
  readonly family: 'IPv4' | 'IPv6'
  readonly address: string
  readonly mac: string
  readonly internal: boolean
  readonly cidr: string
}
export interface Namespace {
  readonly interfaces: Readonly<Record<string, readonly Address[]>>
  readonly routes: string
}

export const ipv4 = (address: string, prefix: number, mac = BRIDGE_MAC): Address => ({
  ...{ family: 'IPv4', address, mac, internal: false, cidr: `${address}/${prefix}` },
})
const HEADER = 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT'
/** `/proc/net/route` as Linux prints it, one `[interface, destination, gateway, flags, mask]` a line. */
export const routeTable = (...rows: readonly (readonly string[])[]): string =>
  [
    HEADER,
    ...rows.map(([i, d, g, f, m]) => `${i}\t${d}\t${g}\t${f}\t0\t0\t0\t${m}\t0\t0\t0  `),
  ].join('\n')

const PRELOAD = `
const fs = require('fs'), os = require('os'), { syncBuiltinESMExports } = require('module')
const read = fs.readFileSync, facts = () => JSON.parse(read(process.env.SHIM_NAMESPACE, 'utf8'))
os.networkInterfaces = () => facts().interfaces
fs.readFileSync = (path, ...rest) => path === '/proc/net/route' ? facts().routes : read(path, ...rest)
syncBuiltinESMExports()
`

export function podmanShim(t: TestContext, network: () => unknown, namespace: Namespace) {
  // Its path has to pass for one of a VM's host tools: not under /tmp.
  const dir = scratch(t, '/var/tmp')
  const [bin, log] = [join(dir, 'bin'), join(dir, 'log')]
  const [facts, preload] = [join(dir, 'namespace.json'), join(dir, 'preload.cjs')]
  mkdirSync(bin)
  const become = (now: Namespace): void => writeFileSync(facts, JSON.stringify(now))
  become(namespace)
  writeFileSync(preload, PRELOAD)
  writeFileSync(join(dir, 'network.json'), JSON.stringify(network()))
  const binary = join(bin, 'podman')
  writeFileSync(
    binary,
    `#!${process.execPath}
const fs = require('fs'), { spawn } = require('child_process')
const [verb, ...rest] = process.argv.slice(2)
const say = what => fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(what) + '\\n')
say({ verb, env: Object.keys(process.env).sort() })
if (verb === 'network') process.stdout.write(fs.readFileSync(${JSON.stringify(join(dir, 'network.json'))}))
else {
  const [flag, node, ...args] = rest
  if (verb !== 'unshare' || flag !== '--rootless-netns') process.exit(125)
  const env = { ...process.env, SHIM_NAMESPACE: ${JSON.stringify(facts)} }
  const child = spawn(node, ['--require', ${JSON.stringify(preload)}, ...args], { env, stdio: 'inherit' })
  process.on('SIGTERM', () => say({ signal: 'SIGTERM' }))
  child.on('exit', code => {
    say({ exit: code })
    process.exit(code ?? 1)
  })
}
`,
    { mode: 0o755 },
  )
  const logged = (): { verb?: string; env?: string[]; signal?: string; exit?: number | null }[] =>
    existsSync(log)
      ? readFileSync(log, 'utf8')
          .trim()
          .split('\n')
          .map(line => JSON.parse(line))
      : []
  return { binary, path: bin, become, logged }
}
