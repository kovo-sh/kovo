#!/usr/bin/env -S node --disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000
/**
 * The `kovo` entry point: harden the process, then load only the command that runs. The scan engine is a dynamic import
 * (`./lib/cli-scan.ts`), so a read-only `kovo inspect` query never pays for it.
 */
import { existsSync, realpathSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import type { AgentExitCode } from '../src/shared/agent-contract/index.ts'
import { hardenCliProcess } from './lib/cli-process-hardening.ts'

export { hardenCliProcess } from './lib/cli-process-hardening.ts'

async function runCommand(argv: readonly string[]): Promise<AgentExitCode> {
  switch (argv[0]) {
    case 'inspect':
      return (await import('./lib/inspect-cli.ts')).runInspectCli(argv.slice(1))
    case 'auth-capture':
      return (await import('./lib/cli-auth-capture.ts')).runAuthCaptureCli(argv.slice(1))
    case 'retest':
      return (await import('./lib/cli-retest.ts')).runRetestCli(argv.slice(1))
    default:
      return (await import('./lib/cli-scan.ts')).runCli(argv)
  }
}

const isMain = Boolean(
  process.argv[1] &&
  (import.meta.url === pathToFileURL(process.argv[1]).href
    || (existsSync(process.argv[1]) && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href)),
)

if (isMain) {
  try {
    hardenCliProcess()
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    process.exitCode = 1
    process.exit(1)
  }
  runCommand(process.argv.slice(2))
    .then(code => {
      process.exitCode = code
    })
    .catch(err => {
      console.error(`[kovo] Fatal CLI error: ${err instanceof Error ? err.message : String(err)}`)
      process.exitCode = 1
    })
    .finally(() => scheduleCliExitSafetyNet())
}

/**
 * Bounded entrypoint-only safety net: every scan resource is closed in `runCli`'s `finally`, so the process should
 * exit on its own. If a stray handle still holds the event loop after a grace period, name the handle types on
 * stderr (no values) and exit with the already-computed `process.exitCode` instead of hanging until killed.
 * The timer is `unref()`ed, so it never delays a clean natural exit.
 */
function scheduleCliExitSafetyNet(graceMs = 5_000): void {
  setTimeout(() => {
    const handles = process.getActiveResourcesInfo().filter(kind => kind !== 'Timeout')
    console.error(`[kovo] Open handles kept the CLI alive ${graceMs}ms after the scan finished (${handles.join(', ') || 'unknown'}); exiting.`)
    process.exit(process.exitCode ?? 1)
  }, graceMs).unref()
}
