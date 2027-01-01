// Host ports: terminal prompts and the Windows boot id. `kovo setup` never opens a browser: the user clicks the OpenRouter
// sign-in link once they know what it is for.
import { createInterface } from 'node:readline/promises'
import { runWindowsPowerShell } from './runtime/index.mjs'
import { CliError } from './util.mjs'

/** @param {string} question @param {() => void} [onLeft] called when the person ends the question (Ctrl+C, Ctrl+D) instead of answering */
export async function ask(question, onLeft = () => {}) {
  const rl = createInterface({ input: process.stdin, output: process.stderr })
  const abort = new AbortController()
  rl.once('close', () => abort.abort())
  try {
    return (await rl.question(question, { signal: abort.signal })).trim()
  } catch (error) {
    if (error.name === 'AbortError' || error.code === 'ERR_USE_AFTER_CLOSE') {
      onLeft()
      return ''
    }
    throw error
  } finally {
    rl.close()
  }
}

/**
 * A question with yes or no. Enter takes the default; who ends the question has not answered it, and any other word is no yes.
 * @param {(question: string, onLeft: () => void) => Promise<string>} askPerson @param {string} question @param {'yes' | 'no'} byDefault
 * @returns {Promise<'yes' | 'no' | 'left'>}
 */
export async function confirm(askPerson, question, byDefault) {
  let left = false
  const answer = await askPerson(`${question} [${byDefault === 'yes' ? 'Y/n' : 'y/N'}]\n> `, () => {
    left = true
  })
  if (left) return 'left'
  const word = String(answer).trim()
  if (word === '') return byDefault
  return /^y(es)?$/i.test(word) ? 'yes' : 'no'
}

/** macOS gives each start of the computer an id of its own. */
const MAC_BOOT_ID = 'kern.bootsessionuuid'

/**
 * Which start of the computer this is, on Windows and macOS. On Windows its boot counter (incremented once per boot, readable without admin). Unlike `LastBootUpTime`, which is
 * derived from the wall clock and moves when the clock is changed, it changes only when Windows actually restarts.
 */
const BOOT_ID_KEY = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters'
export async function bootId(ctx) {
  if (ctx.platform === 'darwin') {
    const { code, stdout } = await ctx.runner('sysctl', ['-n', MAC_BOOT_ID], {})
    if (code !== 0 || stdout.trim() === '') throw new CliError('Could not read the id of this start of the Mac.')
    return stdout.trim()
  }
  const res = await runWindowsPowerShell(ctx, `(Get-ItemProperty -LiteralPath '${BOOT_ID_KEY}' -Name BootId).BootId`)
  if (res.code !== 0 || !/^\d+$/.test(res.stdout.trim()))
    throw new CliError('Could not read the Windows boot id.')
  return `boot-${res.stdout.trim()}`
}
