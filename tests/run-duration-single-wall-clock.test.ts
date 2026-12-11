/**
 * Deep Audit R2 L08 P0-3. Hermetic and fast: no store, network, or Docker.
 *
 * - The unwired pause-aware `ActiveClock` is gone: run duration is the single wall-clock path.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'

const REPO_ROOT = resolve(import.meta.dirname, '..')

describe('run duration has a single wall-clock path (unwired ActiveClock removed)', () => {
  test('active-clock module is deleted and nothing under src/ or worker/ references it', () => {
    assert.equal(
      existsSync(join(REPO_ROOT, 'src/server/orchestration/scope/active-clock.ts')),
      false,
    )
    const offenders: string[] = []
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        if (name === 'node_modules') continue
        const full = join(dir, name)
        if (statSync(full).isDirectory()) walk(full)
        else if (
          /\.(?:ts|mts)$/.test(name) &&
          /active-clock|ActiveClock|AssignmentClock/.test(readFileSync(full, 'utf8'))
        )
          offenders.push(full)
      }
    }
    for (const root of ['src', 'worker'])
      if (existsSync(join(REPO_ROOT, root))) walk(join(REPO_ROOT, root))
    assert.deepEqual(offenders, [])
  })
})
