// How a program of this computer is run for a sandbox runtime. Every command loads this file: it stands on nothing heavy.
import { redactText } from '../fix-prompt.mjs'
import { wslenvWithoutPaths } from './windows-host.mjs'

/** Use the CLI's environment and runner for native runtime commands. */
export function runtimeCommandContext(ctx) {
  return {
    exec: (command, args, options) => {
      const env = { ...ctx.env, ...options?.env }
      return ctx.runner(command, args, { ...options, env: env.WSLENV ? { ...env, WSLENV: wslenvWithoutPaths(env.WSLENV) } : env })
    },
    log: line => {
      if (ctx.env.KOVO_DEBUG) ctx.err(redactText(line))
    },
  }
}

/** Run Windows PowerShell without a profile or terminal input. */
export function runWindowsPowerShell(ctx, script, options = {}) {
  return runtimeCommandContext(ctx).exec(
    'powershell',
    ['-NoProfile', '-NonInteractive', '-Command', script],
    options,
  )
}
