/**
 * Rung 1 (real engine): the root reader never copies a host bind, a volume backed by a host directory, or any volume of a
 * non-root primary; an abort while its stream starts stays that abort and leaves no helper behind.
 *
 * Gate and containment: `helpers/lab-fork-real-docker.ts`.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { chmodSync, realpathSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import type { AttachMount } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import type { StackSourceCopy } from '../src/server/runtime/lab/lab-fork-stack-mounts.ts'
import { LabVolumeCloneError } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import {
  ENGINE_SKIP,
  ROOT_ONLY_DIR,
  copyRig,
  requireEngine,
  scratchDir,
  together,
} from './helpers/lab-fork-real-docker.ts'

const REAL = { skip: ENGINE_SKIP, timeout: 60_000 }

test(
  'live daemon: the root reader opens no host path, and nothing its primary could not read',
  REAL,
  async t => {
    requireEngine()
    const r = copyRig(t)
    // No test may own a file as root here: a `0600` one of this user is as closed to the fork user.
    const dir = realpathSync(scratchDir(t, 'kfro-'))
    chmodSync(dir, 0o755)
    const key = join(dir, 'secret-key')
    writeFileSync(key, 'secret', { mode: 0o600 })
    const bind: AttachMount = { kind: 'bind', source: key, target: '/srv/key', readOnly: false }
    const options = ['type=none', 'o=bind', `device=${dir}`].flatMap(o => ['--opt', o])
    const refused = async (copy: Promise<StackSourceCopy>): Promise<void> => {
      const { kind, detail } = { detail: '', ...(await copy) }
      assert.equal(kind, 'refused')
      assert.match(detail, /holds an entry 65532:65532 may not read/)
    }
    await together(
      () => refused(r.copy(bind, 'root')),
      async () =>
        assert.rejects(
          r.copy(await r.volume('bind-backed', ...options), 'root'),
          (err: unknown) => err instanceof LabVolumeCloneError,
        ),
      async () => {
        const live = await r.volume('secret-dir')
        assert.ok(live.kind === 'volume')
        await r.sh(`type=volume,source=${live.name},target=${ROOT_ONLY_DIR}`, ':')
        await refused(r.copy(live, 'non_root'))
      },
    )
    assert.equal(r.streamed(), 0, 'no reader ever started')
  },
)

test(
  'live daemon: an abort while the stream starts stays that abort and leaves no helper',
  REAL,
  async t => {
    requireEngine()
    const r = copyRig(t)
    const live = await r.volume('secret-dir')
    assert.ok(live.kind === 'volume')
    await r.sh(`type=volume,source=${live.name},target=${ROOT_ONLY_DIR}`, ':')
    const caller = new AbortController()
    const gone = new Error('caller gone')
    r.onStream(() => r.streamed() === 2 && caller.abort(gone))
    const within = AbortSignal.any([caller.signal, r.signal])
    await assert.rejects(r.copy(live, 'root', within), gone)
    assert.equal(await r.containers(), '')
  },
)
