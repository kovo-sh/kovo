/** A worker shell for engine tests without Docker: a real host `bash` that reaches the run's builtins through the relay. */
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import { RELAY_DIRNAME } from '../../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { spawnDisposable } from './disposable.ts'

/** A shell session on the host whose `/kovo-scratch` is the workspace's own folder. */
export function hostShell(t: TestContext, scratchDir: string | undefined) {
  const real = (text: string) => text.replaceAll('/kovo-scratch', scratchDir ?? '/nowhere')
  return async ({ command }: { command: string }) => {
    const bin = mkdtempSync(join(tmpdir(), 'kovo-shims-'))
    if (scratchDir !== undefined) {
      const shims = join(scratchDir, RELAY_DIRNAME, 'bin')
      for (const name of readdirSync(shims))
        writeFileSync(join(bin, name), real(readFileSync(join(shims, name), 'utf8')), {
          mode: 0o700,
        })
    }
    const env = { PATH: `${bin}:${dirname(process.execPath)}:/usr/bin:/bin` }
    try {
      const { child } = spawnDisposable(t, 'bash', ['-c', real(command)], {
        ...{ env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 4_000 },
      })
      const texts = ['', '']
      child.stdout?.on('data', chunk => (texts[0] += String(chunk)))
      child.stderr?.on('data', chunk => (texts[1] += String(chunk)))
      const exitCode = await new Promise<number>((resolve, reject) => {
        child.on('error', reject)
        child.on('close', code => resolve(code ?? 1))
      })
      const [stdout = '', stderr = ''] = texts
      return {
        ...{ exitCode, stdout, stderr, signal: null, timedOut: false, durationMs: 1 },
        ...{ truncated: false as const, totalBytes: Buffer.byteLength(stdout + stderr) },
      }
    } finally {
      rmSync(bin, { recursive: true, force: true })
    }
  }
}
