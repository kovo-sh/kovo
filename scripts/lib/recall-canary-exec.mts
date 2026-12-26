/** recall-canary-exec: the child-process runner of every recall-canary step, and the preflight's data-dir custody. */
import { spawn } from 'node:child_process'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { codeOrNull, snapshotPreflightDataDir } from './recall-canary-collect.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')

export interface RunArgvResult {
  readonly code: number
  readonly stdout: string
  /** Set only when the process could not be spawned (`code` is then 127). */
  readonly error?: string
}

/** Spawn argv; stdout captured (or inherited to stderr when `stream`), stderr inherited. 127 on spawn error. */
export function runArgv(
  argv: readonly string[],
  {
    cwd = REPO_ROOT,
    env = process.env,
    stream = false,
  }: { readonly cwd?: string; readonly env?: NodeJS.ProcessEnv; readonly stream?: boolean } = {},
): Promise<RunArgvResult> {
  return new Promise(res => {
    let stdout = ''
    const child = spawn(argv[0]!, argv.slice(1), {
      cwd,
      env,
      stdio: ['ignore', stream ? process.stderr : 'pipe', 'inherit'],
    })
    child.stdout?.setEncoding('utf8').on('data', (d: string) => (stdout += d))
    child.on('error', (err: NodeJS.ErrnoException) =>
      res({ code: 127, stdout, error: err.code ?? 'spawn_error' }),
    )
    child.on('close', code => res({ code: code ?? 1, stdout }))
  })
}

/** Preflight against an ephemeral data-dir snapshot (never the live dir or its process lock); always cleaned. */
export async function runPreflightOnSnapshot(step: {
  readonly sourceDataDir: string
  readonly scratchRoot: string
  readonly argv: readonly string[]
}): Promise<RunArgvResult> {
  let snap
  try {
    snap = snapshotPreflightDataDir(step.sourceDataDir, step.scratchRoot)
  } catch (err) {
    // Fails closed as preflight_failed; only the fs/sqlite error code leaves, never a path or message.
    const code = codeOrNull((err as NodeJS.ErrnoException | null)?.code) ?? 'error'
    return { code: 1, stdout: '', error: `snapshot_failed:${code}` }
  }
  const onExit = () => snap.cleanup()
  process.once('exit', onExit)
  try {
    return await runArgv([...step.argv, snap.dir])
  } finally {
    process.off('exit', onExit)
    snap.cleanup()
  }
}
