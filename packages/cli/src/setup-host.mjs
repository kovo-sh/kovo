// Host ports used by `kovo setup`: terminal prompts, the default browser (the OpenRouter sign-in) and the Windows boot id.
import { createInterface } from 'node:readline/promises'
import { runWindowsPowerShell, runtimeCommandContext } from './runtime/index.mjs'
import * as windows from './runtime/windows.mjs'
import { CliError } from './util.mjs'

export async function ask(question) {
  const rl = createInterface({ input: process.stdin, output: process.stderr })
  const abort = new AbortController()
  rl.once('close', () => abort.abort())
  try {
    return (await rl.question(question, { signal: abort.signal })).trim()
  } catch (error) {
    if (error.name === 'AbortError' || error.code === 'ERR_USE_AFTER_CLOSE') return ''
    throw error
  } finally {
    rl.close()
  }
}

/** An opener that fails does so within this time; one that still runs has become the browser, or is starting it. */
const OPENER_SETTLE_MS = 1_500
/** PowerShell alone needs seconds to start. It ends once Windows has the link, so this bounds only a stuck one. */
const WINDOWS_OPENER_SETTLE_MS = 30_000

/**
 * Open `url` in the default browser without waiting for the browser, which may live on as the opener's child. Throws when
 * the opener is missing or fails at once; the caller shows the link either way.
 */
export async function openBrowser(ctx, url) {
  if (ctx.platform === 'win32') {
    const host = runtimeCommandContext(ctx)
    const exec = (command, args, options) => host.exec(command, args, { ...options, handOffMs: WINDOWS_OPENER_SETTLE_MS })
    const result = await windows.openDashboard({ ...host, exec }, url)
    if (result.kind === 'opened') return
    throw new Error('Windows could not open the default browser.')
  }
  const result = await ctx.runner(ctx.platform === 'darwin' ? 'open' : 'xdg-open', [url], {
    env: ctx.env,
    handOffMs: OPENER_SETTLE_MS,
  })
  if (result.code !== 0) throw new Error('Could not open the default browser.')
}

/**
 * Windows' boot counter (incremented once per boot, readable without admin). Unlike `LastBootUpTime`, which is
 * derived from the wall clock and moves when the clock is changed, it changes only when Windows actually restarts.
 */
const BOOT_ID_KEY = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters'
export async function bootId(ctx) {
  const res = await runWindowsPowerShell(ctx, `(Get-ItemProperty -LiteralPath '${BOOT_ID_KEY}' -Name BootId).BootId`)
  if (res.code !== 0 || !/^\d+$/.test(res.stdout.trim()))
    throw new CliError('Could not read the Windows boot id.')
  return `boot-${res.stdout.trim()}`
}
