/**
 * A browser for the stop-signal tests: Playwright itself, started through the real `launch.ts`, drives a small script in
 * place of Chromium. What listens for a signal is then what listens in a scan. The stand-in closes when asked, and takes
 * a moment for it, as Chromium does (about 60 ms with one blank page).
 *
 * Two users: `scan-stop-signal.test.ts` runs this file as a program, which is a scan cut down to its exit hooks, one
 * sandbox and a loop of shell commands. `scan-stop-signal-cli.test.ts` preloads it into the real `kovo scan`
 * (`browserPreload`), so that process holds an open browser from its start.
 */
import { execFile } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync, writeSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { registerExitReaper } from '../../src/server/runtime/sandbox/sandbox-exit-hooks.ts'

const PRELOAD_PARAM = 'open-browser'
/** How often the cut-down scan starts a shell command. */
const COMMAND_EVERY_MS = 25

const CLOSE_TAKES_MS = 100

const STAND_IN = `#!${process.execPath}
const { createReadStream, writeSync } = require('node:fs')
const results = {
  'Browser.getVersion': { product: 'HeadlessChrome/1.0', revision: '1', userAgent: 'HeadlessChrome' },
  'Target.setAutoAttach': {},
  'Browser.close': {},
}
let pending = ''
createReadStream(null, { fd: 3, encoding: 'utf8' })
  .on('data', chunk => {
    const messages = (pending + chunk).split('\\0')
    pending = messages.pop()
    for (const { id, method } of messages.map(text => JSON.parse(text))) {
      const result = results[method]
      const reply = result ? { id, result } : { id, error: { code: -32601, message: 'stand-in' } }
      writeSync(4, JSON.stringify(reply) + '\\0')
      // Not \`process.exit\`: that waits for the open read of the pipe.
      if (method === 'Browser.close') setTimeout(() => process.kill(process.pid, 'SIGKILL'), ${CLOSE_TAKES_MS})
    }
  })
  .on('close', () => process.exit(0))
`

/** The environment in which Playwright looks for its browsers under `dir`, an empty directory of the test. */
export const standInBrowserEnv = (dir: string): Record<string, string> => ({
  PLAYWRIGHT_BROWSERS_PATH: dir,
  PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS: '1',
})

/** Node arguments of a process that opens the stand-in browser before its own program runs. */
export function browserPreload(): readonly string[] {
  const preload = new URL(import.meta.url)
  preload.searchParams.set(PRELOAD_PARAM, '1')
  return ['--import', preload.href]
}

/** Opens the stand-in with the launch options of a scan. */
async function openBrowser(): Promise<void> {
  const launch = () =>
    launchPlaywrightChromium<unknown>(
      buildPlaywrightChromiumLaunchOptions({ insecureNoSandbox: false }),
    )
  // Playwright names the executable it looks for.
  const missing = await launch().then(() => 'a browser was there already', String)
  const executable = /Executable doesn't exist at (.+?)$/m.exec(missing)?.[1]
  if (!executable?.startsWith(process.env['PLAYWRIGHT_BROWSERS_PATH'] ?? '\0'))
    throw new Error(missing)
  mkdirSync(dirname(executable), { recursive: true })
  writeFileSync(executable, STAND_IN, { mode: 0o755 })
  await launch()
}

/**
 * The cut-down scan. Its one reaper removes the sandbox directory every command runs in. Lines on stdout: `ready`,
 * `reaped`, then `command <how it ended>` for each command started after that.
 */
async function main(sandbox: string, browser: string): Promise<void> {
  // Written at once: a signal may end this process right after.
  const say = (line: string): void => void writeSync(1, `${line}\n`)
  let reaped = false
  mkdirSync(sandbox)
  registerExitReaper({
    reapSyncAll: () => {
      if (reaped) return
      reaped = true
      rmSync(sandbox, { recursive: true })
      say('reaped')
    },
  })
  if (browser === 'browser') await openBrowser()
  say('ready')
  for (;;) {
    const afterStop = reaped
    const ended = await promisify(execFile)('/bin/sh', ['-c', ':'], { cwd: sandbox }).then(
      () => 'ran',
      (error: NodeJS.ErrnoException) => String(error.code),
    )
    if (afterStop) say(`command ${ended}`)
    await delay(COMMAND_EVERY_MS)
  }
}

if (new URL(import.meta.url).searchParams.has(PRELOAD_PARAM)) await openBrowser()
else if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  await main(join(process.argv[2]!, 'sandbox'), process.argv[3]!)
