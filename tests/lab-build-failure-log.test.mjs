// A failed lab image build reports the failing BuildKit step's first lines (where the app's first build error is)
// plus the log tail (`packages/cli/src/lab-network.mjs` `buildFailureLog`), with the existing tail budget for both.
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const { buildFailureLog, boundedLogTail, LAB_BOOT_LOG_TAIL_LINES } = await import(
  pathToFileURL(join(SRC, 'lab-network.mjs')).href
)

/** A BuildKit plain-progress log whose step #9 prints its first error, then many lines, then fails. */
function buildLog(noise) {
  return [
    '#1 [internal] load build definition from Dockerfile',
    '#1 DONE 0.0s',
    '#9 [app builder 5/6] RUN npm run build',
    '#9 0.41 > next build',
    '#9 9.10 Error: Missing env var STRIPE_PRICE_ID',
    ...Array.from({ length: noise }, (_, i) => `#9 9.2${i} at frame ${i}`),
    '#9 ERROR: process "/bin/sh -c npm run build" did not complete successfully: exit code: 1',
    '------',
    ' > [app builder 5/6] RUN npm run build:',
    '------',
    'failed to solve: process "/bin/sh -c npm run build" did not complete successfully: exit code: 1',
  ].join('\n')
}

test('a long failed build keeps the failing step head with its first error, a gap line, then the tail', () => {
  const log = buildFailureLog(buildLog(200))
  assert.equal(log[0], '#9 [app builder 5/6] RUN npm run build')
  assert.ok(
    log
      .slice(0, LAB_BOOT_LOG_TAIL_LINES)
      .includes('#9 9.10 Error: Missing env var STRIPE_PRICE_ID'),
  )
  assert.equal(log.length, 2 * LAB_BOOT_LOG_TAIL_LINES + 1)
  assert.match(
    log[LAB_BOOT_LOG_TAIL_LINES],
    /^\[\.\.\. \d+ more build log line\(s\) before the last 40 \.\.\.\]$/,
  )
  assert.deepEqual(log.slice(-LAB_BOOT_LOG_TAIL_LINES), boundedLogTail(buildLog(200)))
  assert.ok(
    !boundedLogTail(buildLog(200)).some(l => l.includes('Missing env var')),
    'the plain tail hid it',
  )
})

test('a short failed build, or one with no failing BuildKit step, is the plain tail', () => {
  assert.deepEqual(buildFailureLog(buildLog(3)), boundedLogTail(buildLog(3)))
  const plain = Array.from({ length: 90 }, (_, i) => `line ${i}`).join('\n')
  assert.deepEqual(buildFailureLog(plain), boundedLogTail(plain))
})
