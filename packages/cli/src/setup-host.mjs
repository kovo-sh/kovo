// Host ports used by `kovo setup`: terminal prompts, the default browser and the Windows boot id.
import { createInterface } from 'node:readline/promises'
import { runWindowsPowerShell, runtimeCommandContext } from './runtime/index.mjs'
import * as windows from './runtime/windows.mjs'
import { presentWindowsDashboard } from './setup-windows.mjs'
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

export async function openBrowser(ctx, url) {
  if (ctx.platform === 'win32') {
    const result = await windows.openDashboard(runtimeCommandContext(ctx), url)
    if (result.kind === 'opened') return
    throw new Error('Windows could not open the default browser.')
  }
  const result = await ctx.runner(ctx.platform === 'darwin' ? 'open' : 'xdg-open', [url], {
    env: ctx.env,
  })
  if (result.code !== 0) throw new Error('Could not open the default browser.')
}

export async function presentDashboard(ctx, home, url, restartChoice, deps) {
  if (ctx.platform === 'win32') return presentWindowsDashboard(ctx, deps, url, restartChoice)
  // A direct OS launcher open is a user-typed navigation (`Sec-Fetch-Site: none`), which every server image accepts.
  // Accepted trade-off: the single-use URL sits on the launcher argv for about a second; it is never printed.
  const link = new URL(url)
  if (link.protocol !== 'http:' && link.protocol !== 'https:')
    throw new CliError('Invalid dashboard sign-in link.')
  await openBrowser(ctx, link.href)
  return true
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
