/**
 * The worker containers of a run played by a real host `bash` (no Docker): every lease mounts what the workspace asked
 * for, each container path standing for a host directory. The relay's own shims run as copies whose paths are substituted
 * too, so an in-container `kovo-run` crosses the production socket, token and dispatcher.
 */
import { mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import { RELAY_DIRNAME } from '../../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import type { WorkerShellPool } from '../../src/server/engine/worker-shell-pool.ts'
import { createShellExecRunner } from '../../worker/shell-exec.ts'
import { storeScratchDir } from './store-scratch-root.ts'
import { stubWorkerSession } from './worker-backend-stub.ts'

export function hostBashPool(t: TestContext, reposDir: string): WorkerShellPool {
  const root = storeScratchDir('kovo-pool-')
  t.after(() => rmSync(root, { recursive: true, force: true }))
  let leases = 0
  const acquire: WorkerShellPool['acquire'] = async (_signal, mounts) => {
    const own = join(root, String(++leases))
    mkdirSync(join(own, 'bin'), { recursive: true })
    const dirs = new Map([['/repos', reposDir]])
    // A short link: the relay socket's path has to fit `sun_path`.
    const mount = (path: string, link: string, dir: string) => {
      symlinkSync(dir, join(own, link))
      dirs.set(path, join(own, link))
    }
    if (mounts !== undefined) mount('/kovo-shared', 'p', mounts.sharedDir)
    if (mounts?.kind === 'sticky') mount('/kovo-scratch', 's', mounts.scratchDir)
    const inHost = (text: string): string =>
      text.replace(
        /(?<![\w./-])(\/repos|\/kovo-shared|\/kovo-scratch)(?![\w.-])/g,
        m => dirs.get(m) ?? m,
      )
    const shell = createShellExecRunner({ scratchDir: join(own, 'spill') })
    const session = stubWorkerSession({
      shellExec: async ({ command, timeoutMs, maxInlineBytes }, signal) => {
        signal.throwIfAborted()
        if (mounts?.kind === 'sticky') {
          const shims = join(mounts.scratchDir, RELAY_DIRNAME, 'bin')
          for (const name of readdirSync(shims))
            writeFileSync(join(own, 'bin', name), inHost(readFileSync(join(shims, name), 'utf8')), {
              mode: 0o755,
            })
        }
        return await shell({
          command: inHost(command),
          cwd: reposDir,
          env: { PATH: `${join(own, 'bin')}:${dirname(process.execPath)}:/usr/bin:/bin` },
          ...(timeoutMs === undefined ? {} : { timeoutMs }),
          ...(maxInlineBytes === undefined ? {} : { maxInlineBytes }),
        })
      },
    })
    return { session, release: async () => {} }
  }
  return { acquire } as WorkerShellPool
}
