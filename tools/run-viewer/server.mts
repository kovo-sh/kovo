#!/usr/bin/env node
/** Start the run viewer: a read-only web page over the run folders it is given. */
import { randomBytes } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from '../../scripts/lib/kovo-tmpdir.mjs'
import { RunViewer } from './server/app.ts'
import { parseAllowedHosts, parseAllowlist, type ViewerAuth } from './server/sign-in.ts'

const USAGE = `Usage: node tools/run-viewer/server.mts --roots <dir1,dir2,...> [--port <n>] [--host <address>]
       node tools/run-viewer/server.mts --roots <dir1,dir2,...> --auth tailscale --socket <path>
         [--allowed-domains <d1,d2,...>] [--allowed-accounts <a1,a2,...>]
       node tools/run-viewer/server.mts --roots <dir1,dir2,...> --auth none --socket <path> --allowed-hosts <h1,h2,...>
  --auth token (default)  one shared access token, on a network address
  --auth tailscale        the account \`tailscale serve\` names, on a Unix socket only; at least one domain or account
  --auth none             no sign-in, on a Unix socket only; answers only to these host names (host or host:port)
  [--pages <dir>]  the built pages (default: tools/run-viewer/dist)
  [--keys-dir <dir>]  answer keys, for the "Known vulnerabilities" page; apart from the runs and this checkout
  [--allowed-client-ips-file <path>]  who may open that page; without it, nobody
  Environment: KOVO_RUN_VIEWER_PORT, KOVO_RUN_VIEWER_TOKEN (32 characters or more; made up and printed when unset),
  KOVO_RUN_VIEWER_ALLOWED_DOMAINS, KOVO_RUN_VIEWER_ALLOWED_ACCOUNTS, KOVO_RUN_VIEWER_ALLOWED_HOSTS`
const DEFAULT_PORT = '4180'
const DEFAULT_HOST = '127.0.0.1'

function usageError(message: string): never {
  console.error(`${message}\n${USAGE}`)
  process.exit(2)
}

function readArgs() {
  const string = { type: 'string' } as const
  try {
    return parseArgs({
      options: {
        ...{ roots: string, port: string, host: string, pages: string, auth: string },
        ...{ socket: string, 'allowed-domains': string, 'allowed-accounts': string },
        ...{ 'allowed-hosts': string, 'keys-dir': string, 'allowed-client-ips-file': string },
      },
    }).values
  } catch (error) {
    return usageError(error instanceof Error ? error.message : String(error))
  }
}

type Plan =
  | {
      readonly kind: 'network'
      readonly auth: ViewerAuth
      readonly port: number
      readonly host: string
    }
  | { readonly kind: 'socket'; readonly auth: ViewerAuth; readonly path: string }

const args = readArgs()
const {
  KOVO_RUN_VIEWER_PORT,
  KOVO_RUN_VIEWER_TOKEN: givenToken,
  KOVO_RUN_VIEWER_ALLOWED_DOMAINS,
  KOVO_RUN_VIEWER_ALLOWED_ACCOUNTS,
  KOVO_RUN_VIEWER_ALLOWED_HOSTS,
} = process.env
const portGiven = args.port ?? KOVO_RUN_VIEWER_PORT
const domains = args['allowed-domains'] ?? KOVO_RUN_VIEWER_ALLOWED_DOMAINS
const accounts = args['allowed-accounts'] ?? KOVO_RUN_VIEWER_ALLOWED_ACCOUNTS
const hosts = args['allowed-hosts'] ?? KOVO_RUN_VIEWER_ALLOWED_HOSTS

function tokenPlan(): Plan {
  if (args.socket !== undefined) usageError('--socket needs --auth tailscale or none.')
  if (domains !== undefined || accounts !== undefined)
    usageError('Allowed domains and accounts need --auth tailscale.')
  if (hosts !== undefined) usageError('Allowed hosts need --auth none.')
  const portText = portGiven ?? DEFAULT_PORT
  const port = /^\d+$/.test(portText) ? Number(portText) : Number.NaN
  if (!(port <= 65_535)) usageError('The port must be a number from 0 to 65535.')
  if (givenToken !== undefined && givenToken.length < 32)
    usageError('KOVO_RUN_VIEWER_TOKEN is too short.')
  const token = givenToken ?? randomBytes(32).toString('base64url')
  return { kind: 'network', auth: { kind: 'token', token }, port, host: args.host ?? DEFAULT_HOST }
}

function socketPlan(kind: 'tailscale' | 'none', readAuth: () => ViewerAuth): Plan {
  if (args.host !== undefined || portGiven !== undefined)
    usageError(`--auth ${kind} listens on --socket only; leave out the host and the port.`)
  if (givenToken !== undefined)
    usageError(`--auth ${kind} takes no token; unset KOVO_RUN_VIEWER_TOKEN.`)
  if (!args.socket) return usageError(`--auth ${kind} needs --socket.`)
  try {
    return { kind: 'socket', auth: readAuth(), path: args.socket }
  } catch (error) {
    return usageError(error instanceof Error ? error.message : String(error))
  }
}

function tailscalePlan(): Plan {
  if (hosts !== undefined) usageError('Allowed hosts need --auth none.')
  return socketPlan('tailscale', () => ({
    ...{ kind: 'tailscale', ...parseAllowlist(domains ?? '', accounts ?? '') },
  }))
}

function openPlan(): Plan {
  if (domains !== undefined || accounts !== undefined)
    usageError('Allowed domains and accounts need --auth tailscale.')
  return socketPlan('none', () => ({ kind: 'none', allowedHosts: parseAllowedHosts(hosts ?? '') }))
}

const PLANS = new Map([
  ['token', tokenPlan],
  ['tailscale', tailscalePlan],
  ['none', openPlan],
])

const roots = (args.roots ?? '').split(',').filter(root => root.trim() !== '')
if (roots.length === 0) usageError('--roots is required.')
const auth = args.auth ?? 'token'
const plan = (PLANS.get(auth) ?? (() => usageError('--auth must be token, tailscale or none.')))()
const pagesDir = args.pages ?? join(import.meta.dirname, 'dist')
if (!existsSync(join(pagesDir, 'index.html')))
  usageError('Build the pages first: npx vite build tools/run-viewer')

const { 'keys-dir': keysDir, 'allowed-client-ips-file': file } = args
if (keysDir === undefined && file !== undefined)
  usageError('--allowed-client-ips-file needs --keys-dir.')
const callers =
  file === undefined ? ({ kind: 'nobody' } as const) : ({ kind: 'listed_in', file } as const)
const knownVulns = keysDir === undefined ? {} : { knownVulns: { keysDir, callers } }

const workRoot = mkdtempSync(join(resolveKovoTmpDir(), 'run-viewer-'))
process.once('exit', () => rmSync(workRoot, { recursive: true, force: true }))
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => process.exit(0))

const viewer = new RunViewer({ roots, auth: plan.auth, pagesDir, workRoot, ...knownVulns })
if (plan.kind === 'socket') {
  await viewer.listenSocket(plan.path)
  process.once('exit', () => rmSync(plan.path, { force: true }))
  console.log(`Run viewer: unix:${plan.path}`)
} else {
  const server = await viewer.listen(plan.port, plan.host)
  const { address, port: bound, family } = server.address() as AddressInfo
  console.log(`Run viewer: http://${family === 'IPv6' ? `[${address}]` : address}:${bound}/`)
  if (plan.auth.kind === 'token' && givenToken === undefined)
    console.log(`Access token: ${plan.auth.token}`)
}
