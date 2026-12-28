// Host ports: terminal prompts and the Windows boot id. `kovo setup` never opens a browser: the user clicks the OpenRouter
// sign-in link once they know what it is for.
import { createInterface } from 'node:readline/promises'
import { runWindowsPowerShell } from './runtime/index.mjs'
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
