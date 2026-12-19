/**
 * Static guard (<1s): the main-alone whole-tree probe has ONE caller, the main-health primitive
 * (scripts/lib/main-health-verdict.mts: async, single-flight per main sha, fault never cached). Any other
 * `scripts/**` file that imports the probe module or names its probe entry points re-opens the dual path
 * (a sync probe on the dispatcher's event loop, a private per-node cache) this primitive replaced.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PRIMITIVE = 'scripts/lib/main-health-verdict.mts'
/** The probe module defines the entry points (its child entry runs the sync probe in its own process). */
const PROBE_MODULE = 'scripts/lib/kovo-dispatch-main-alone-probe.mts'
const PROBE_SYMBOLS = ['probeMainAloneOffLoop', 'probeMainPreEnqueueRed'] as const
const SOURCE_EXT = /\.(?:[cm]?[jt]s)$/

function scriptFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const p = join(dir, e.name)
    if (e.isDirectory()) return e.name === 'node_modules' ? [] : scriptFiles(p)
    return SOURCE_EXT.test(e.name) ? [p] : []
  })
}

test('only the main-health primitive calls the main-alone probe (no scripts/** dual path)', () => {
  const offenders: string[] = []
  for (const file of scriptFiles(join(REPO_ROOT, 'scripts'))) {
    const rel = relative(REPO_ROOT, file)
    if (rel === PRIMITIVE || rel === PROBE_MODULE) continue
    const text = readFileSync(file, 'utf8')
    if (text.includes('kovo-dispatch-main-alone-probe'))
      offenders.push(`${rel}: imports the probe module`)
    for (const sym of PROBE_SYMBOLS) if (text.includes(sym)) offenders.push(`${rel}: names ${sym}`)
  }
  assert.deepEqual(offenders, [], `route through ${PRIMITIVE} instead:\n${offenders.join('\n')}`)
})

test('the primitive is the probe module importer, and runs it off the event loop', () => {
  const text = readFileSync(join(REPO_ROOT, PRIMITIVE), 'utf8')
  assert.ok(text.includes('probeMainAloneOffLoop'), 'the primitive must own the off-loop probe')
  assert.ok(
    !text.includes('probeMainPreEnqueueRed('),
    'the sync probe never runs in the dispatcher',
  )
})
