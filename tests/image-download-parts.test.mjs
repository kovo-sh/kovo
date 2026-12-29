/**
 * The download of Kovo's images says how many parts of the image are here, as `docker pull` prints them, in the same
 * line as the count and the size, and that Docker unpacks it once all are. `kovo setup` runs against a stand-in engine.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { readJob } from '../packages/cli/src/background-job.mjs'
import { pullStackImages, resolveStackConfig } from '../packages/cli/src/stack.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const [A, B, C] = ['a1b2c3d4e5f6', 'b1b2c3d4e5f6', 'c1b2c3d4e5f6']
/** What `docker pull` prints when its output is no terminal. */
const PULL = [
  'sha-1: Pulling from kovo-sh/kovo',
  ...[`${A}: Already exists`, `${B}: Pulling fs layer`, `${C}: Pulling fs layer`],
  ...[
    `${B}: Verifying Checksum`,
    `${B}: Download complete`,
    `${B}: Pull complete`,
    `${C}: Download complete`,
  ],
  'Digest: sha256:0123',
]

/** The download line after each line the engine printed. */
async function labelsOf(t, printed) {
  const h = harness(t)
  const labels = []
  const { startStack } = h.setup
  Object.assign(h.setup, {
    imageDownloads: async (ctx, home) => [
      { image: resolveStackConfig(ctx, home).kovoImage, mb: 505, older: false },
    ],
    startStack: async ctx => {
      await pullStackImages(ctx, resolveStackConfig(ctx, h.home), { json: true })
      return startStack()
    },
  })
  const runner = async (_cmd, args, options) => {
    const downloaded = args.at(-1) === resolveStackConfig({ env: {} }, h.home).kovoImage
    if (args.includes('inspect')) return { code: downloaded ? 1 : 0, stdout: '', stderr: '' }
    if (args.at(-2) !== 'pull') return { code: 0, stdout: '', stderr: '' }
    for (const line of printed) {
      options.onLine?.(line)
      labels.push(readJob(h.home, 'start').progress.label)
    }
    return { code: 0, stdout: '', stderr: '' }
  }
  const out = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'], { runner })
  assert.equal(out.data.complete, true, out.stdout)
  return labels
}

test('each part that arrived moves the line of the download', async t => {
  const labels = await labelsOf(t, PULL)
  const line = parts => `downloading Kovo's images (1 of 1, 505 MB${parts})`
  assert.equal(labels[0], line(''))
  assert.equal(labels[3], line(', 1 of 3 parts here'))
  assert.equal(labels[4], line(', 1 of 3 parts here'))
  assert.equal(labels[5], line(', 2 of 3 parts here'))
  assert.equal(labels[6], line(', 2 of 3 parts here'), 'unpacked, not arrived twice')
  assert.equal(labels[7], "unpacking Kovo's images (1 of 1, 505 MB)")
  assert.equal(labels.at(-1), labels[7])
})

test('an engine that prints no parts leaves the line as it is', async t => {
  assert.deepEqual(
    new Set(await labelsOf(t, ['Using default tag: latest', 'pulling'])),
    new Set(["downloading Kovo's images (1 of 1, 505 MB)"]),
  )
})
