/**
 * `kovo-dispatch.mjs worker-exec` refuses a host without the `mise.toml`-pinned Node with the typed exit-78 line on
 * every backend (claude, the fable seam probe, codex) before any worker-env build; never an untyped
 * NODE_RUNTIME_MISMATCH throw from `resolveWorkerEnv`, and never a worker spawn.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  NODE_RUNTIME_MISMATCH,
  NODE_RUNTIME_MISMATCH_EXIT,
} from '../scripts/lib/node-runtime-pin.mts'

type Sink = { write: (s: string) => boolean }
const { runWorkerExec } = (await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)) as {
  runWorkerExec: (
    argv: string[],
    deps: Record<string, unknown> & { stdout: Sink; stderr: Sink },
  ) => Promise<number>
}

const BASE = 'a'.repeat(40)
const OFF_PIN = { version: 'v0.0.1', execPath: '/nonexistent/node-off-pin/bin/node' }

for (const model of ['opus', 'fable', 'sol']) {
  test(`worker-exec --model ${model}: host without the pinned Node gets the typed exit-78 refusal`, async t => {
    const miseDataDir = mkdtempSync(join(tmpdir(), 'kovo-worker-exec-node-pin-'))
    t.after(() => rmSync(miseDataDir, { recursive: true, force: true }))
    let out = ''
    let err = ''
    const spawned: string[] = []
    const code = await runWorkerExec(
      [
        '--stream',
        'node-pin-probe',
        '--mode',
        'research',
        '--model',
        model,
        '--base',
        BASE,
        '--prompt-b64',
        Buffer.from('x').toString('base64'),
      ],
      {
        env: { MISE_DATA_DIR: miseDataDir, PATH: '/nonexistent' },
        nodeRuntime: OFF_PIN,
        cwd: miseDataDir,
        stdout: { write: (s: string) => ((out += s), true) },
        stderr: { write: (s: string) => ((err += s), true) },
        runCodexWorker: async () => (spawned.push('codex'), { exitCode: 0 }),
        runDispatch: async () => (spawned.push('claude'), { exitCode: 0 }),
      },
    )
    assert.equal(code, NODE_RUNTIME_MISMATCH_EXIT)
    assert.match(err, new RegExp(`${NODE_RUNTIME_MISMATCH} running=v0\\.0\\.1`))
    assert.match(out, /status=failed exit=78 stream=node-pin-probe .*reason=node-runtime-mismatch/)
    assert.deepEqual(spawned, [])
  })
}
