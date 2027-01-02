/**
 * Rung 1 (real engine): a root primary's volume holding a `0700` directory of `0600` files, or a mix of readable and
 * root-only entries, is copied through the read-only root reader and is then the fork user's; the live volume never
 * changes.
 *
 * Gate and containment: `helpers/lab-fork-real-docker.ts`.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { mountCloneValue } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import {
  ENGINE_SKIP,
  OWNER,
  ROOT_ONLY_DIR,
  copiedTo,
  copyRig,
  requireEngine,
  together,
} from './helpers/lab-fork-real-docker.ts'

const REAL = { skip: ENGINE_SKIP }

test(
  'live daemon: a root primary volume of 0700 / 0600 root files is copied to its fork user',
  REAL,
  async t => {
    requireEngine()
    const r = copyRig(t)
    const live = await r.volume('secret-dir')
    assert.ok(live.kind === 'volume')
    const seeded = `type=volume,source=${live.name},target=${ROOT_ONLY_DIR}`
    const stat = `stat -c '%u %a' ${ROOT_ONLY_DIR}`
    assert.equal(await r.sh(seeded, stat), '0 700')
    await assert.rejects(r.sh(seeded, `ls ${ROOT_ONLY_DIR}`), /Permission denied/)

    const volume = copiedTo(await r.copy(live, 'root'))
    assert.equal(r.streamed(), 2, 'one reader and one writer')
    const owner = OWNER.split(':')[0]
    const clone = mountCloneValue(volume, ROOT_ONLY_DIR)
    const file = `${ROOT_ONLY_DIR}/aux-cache`
    await together(
      async () =>
        assert.equal(
          await r.sh(clone, `${stat}; stat -c '%u %a' ${file}`),
          `${owner} 700\n${owner} 600`,
        ),
      async () =>
        assert.ok(Number(await r.sh(clone, `cat ${file} | wc -c`)) > 0, 'its bytes are readable'),
    )
    assert.equal(await r.sh(clone, `echo fork > ${file} && cat ${file}`), 'fork')
    assert.equal(await r.sh(seeded, stat), '0 700', 'the live volume never changes')
    assert.equal(await r.containers(), '')
  },
)

test(
  'live daemon: the stream finishes what a denied copy left partial, links and modes included',
  REAL,
  async t => {
    requireEngine()
    const r = copyRig(t)
    const live = await r.volume('mixed-dir')
    assert.ok(live.kind === 'volume')
    // The image's `/etc`: links and readable files beside `0600` and `0640` ones of root.
    const seeded = `type=volume,source=${live.name},target=/etc`
    await assert.rejects(r.sh(seeded, 'cat /etc/.pwd.lock'), /Permission denied/)
    const volume = copiedTo(await r.copy(live, 'root'))
    assert.equal(r.streamed(), 2)
    const tree = "cd /srv && find . -printf '%P %y %m %l\\n' | sort"
    const clone = mountCloneValue(volume, '/srv')
    await together(
      async () => {
        const [before, copied] = await Promise.all([
          r.sh(`type=volume,source=${live.name},target=/srv,readonly`, tree),
          r.sh(clone, tree),
        ])
        assert.match(before, /^\.pwd\.lock f 600 $/m)
        assert.match(before, / l 777 \S+$/m)
        assert.equal(copied, before)
      },
      async () =>
        assert.equal(await r.sh(clone, 'find /srv ! -user 65532 -o -type f ! -readable'), ''),
    )
  },
)
