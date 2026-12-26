#!/usr/bin/env node
/** Start the run viewer: a read-only web page over the run folders it is given. */
import { randomBytes } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from '../../scripts/lib/kovo-tmpdir.mjs'
import { RunViewer } from './server/app.ts'

const USAGE = `Usage: node tools/run-viewer/server.mts --roots <dir1,dir2,...> [--port <n>] [--host <address>]
  [--pages <dir>]  the built pages (default: tools/run-viewer/dist)
  Environment: KOVO_RUN_VIEWER_PORT, KOVO_RUN_VIEWER_TOKEN (32 characters or more; made up and printed when unset)`
const DEFAULT_PORT = '4180'
const DEFAULT_HOST = '127.0.0.1'

function usageError(message: string): never {
  console.error(`${message}\n${USAGE}`)
  process.exit(2)
}

function readArgs() {
  const string = { type: 'string' } as const
  try {
    return parseArgs({ options: { roots: string, port: string, host: string, pages: string } })
      .values
  } catch (error) {
    return usageError(error instanceof Error ? error.message : String(error))
  }
}

const args = readArgs()
const { KOVO_RUN_VIEWER_PORT, KOVO_RUN_VIEWER_TOKEN: givenToken } = process.env
const roots = (args.roots ?? '').split(',').filter(root => root.trim() !== '')
if (roots.length === 0) usageError('--roots is required.')
const portText = args.port ?? KOVO_RUN_VIEWER_PORT ?? DEFAULT_PORT
const port = /^\d+$/.test(portText) ? Number(portText) : Number.NaN
if (!(port <= 65_535)) usageError('The port must be a number from 0 to 65535.')
if (givenToken !== undefined && givenToken.length < 32)
  usageError('KOVO_RUN_VIEWER_TOKEN is too short.')
const pagesDir = args.pages ?? join(import.meta.dirname, 'dist')
if (!existsSync(join(pagesDir, 'index.html')))
  usageError('Build the pages first: npx vite build tools/run-viewer')

const workRoot = mkdtempSync(join(resolveKovoTmpDir(), 'run-viewer-'))
process.once('exit', () => rmSync(workRoot, { recursive: true, force: true }))
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => process.exit(0))

const token = givenToken ?? randomBytes(32).toString('base64url')
const viewer = new RunViewer({ roots, token, pagesDir, workRoot })
const server = await viewer.listen(port, args.host ?? DEFAULT_HOST)
const { address, port: bound, family } = server.address() as AddressInfo
console.log(`Run viewer: http://${family === 'IPv6' ? `[${address}]` : address}:${bound}/`)
if (givenToken === undefined) console.log(`Access token: ${token}`)
