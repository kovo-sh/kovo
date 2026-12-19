import { spawn, spawnSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { closeExit, type ChildExit } from './merge-infra-verdict.mts'

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

function dockerUsable(): boolean {
  const probe = spawnSync('docker', ['info'], { stdio: 'ignore', timeout: 10_000 })
  return probe.status === 0
}

interface RunResult {
  code: number | null
  wallMs: number
  exit: ChildExit
  /** True when the battery's hard stop fired (the child ignored its own budget/teardown). */
  timedOut: boolean
}

export async function spawnLogged(input: {
  command: string
  args: string[]
  cwd: string
  env: NodeJS.ProcessEnv
  logPath: string
  docker: boolean
  /** Hard-kill the process group after this wall time. Default: 1 hour. */
  killAfterMs?: number
}): Promise<RunResult> {
  mkdirSync(dirname(input.logPath), { recursive: true, mode: 0o700 })
  const started = Date.now()
  const direct = [input.command, ...input.args].map(shellQuote).join(' ')
  const shellCommand = `cd ${shellQuote(input.cwd)} && ${direct}`
  const useNewgrp = input.docker && !dockerUsable()
  const command = useNewgrp ? 'newgrp' : input.docker ? '/bin/bash' : input.command
  const args = useNewgrp
    ? ['docker', '-c', shellCommand]
    : input.docker
      ? ['-lc', shellCommand]
      : input.args
  const timeoutMs = input.killAfterMs ?? 3_600_000
  const exit = await new Promise<ChildExit>(resolvePromise => {
    const child = spawn(command, args, {
      cwd: input.cwd,
      env: input.env,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    })
    let output = ''
    const cap = 200_000
    const absorb = (chunk: Buffer) => {
      if (output.length < cap) output += chunk.toString('utf8')
    }
    child.stdout.on('data', absorb)
    child.stderr.on('data', absorb)
    const killGroup = (signal: NodeJS.Signals) => {
      try {
        if (child.pid) process.kill(-child.pid, signal)
      } catch {
        try {
          child.kill(signal)
        } catch {
          /* already gone */
        }
      }
    }
    let timedOut = false
    let hardKill: ReturnType<typeof setTimeout> | undefined
    const grace = setTimeout(() => {
      timedOut = true
      absorb(
        Buffer.from(
          '\n[battery] hard stop: child exceeded its wall budget; terminating process group\n',
        ),
      )
      killGroup('SIGTERM')
      hardKill = setTimeout(() => killGroup('SIGKILL'), 8_000)
    }, timeoutMs)
    grace.unref?.()
    let settled = false
    const settle = (exit: ChildExit) => {
      if (settled) return
      settled = true
      clearTimeout(grace)
      if (hardKill) clearTimeout(hardKill)
      writeFileSync(input.logPath, output, { mode: 0o600 })
      resolvePromise(exit)
    }
    child.once('error', error => {
      output += `\n[spawn error] ${error.message}\n`
      settle({ kind: 'spawn_error', message: error.message })
    })
    child.once('close', (code, signal) =>
      settle(closeExit(code, signal, timedOut ? `${timeoutMs}ms` : '')),
    )
  })
  const code = exit.kind === 'spawn_error' ? 127 : exit.kind === 'exited' ? exit.code : null
  return { exit, code, wallMs: Date.now() - started, timedOut: exit.kind === 'timed_out' }
}
