/**
 * Every `scenarios/*.ts` through the real `Execution` over loopback HTTP, SQLite and SSE: the flaw is confirmed on the
 * vulnerable build, nothing is on the hardened one, and each planned fault landed. $0 LLM, no Docker, no Chromium.
 * Part 1 of the suite (`sim-loopback-suite.ts`); it also checks that the parts run every scenario exactly once.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { loadScenarios } from './sim-loopback-scenario.ts'
import {
  defineLoopbackScenarioPart,
  LOOPBACK_SUITE,
  scenariosOfPart,
} from './sim-loopback-suite.ts'

const scenarios = await loadScenarios()

test('every fault app has a scenario, dev and held-out alike', () => {
  const apps = new Set([...scenarios.values()].map(s => s.app))
  assert.deepEqual([...apps].map(a => `${a.cohort} ${a.name}`).sort(), [
    'dev jvm-pg',
    'dev php-mysql',
    'held_out go-http',
    'held_out node-sqlite',
  ])
})

test('the part files run every scenario exactly once', () => {
  const files = readdirSync(import.meta.dirname).filter(
    f => f.startsWith(LOOPBACK_SUITE) && f.endsWith('.test.ts'),
  )
  const slices = files.map(f =>
    scenariosOfPart(scenarios.keys(), pathToFileURL(join(import.meta.dirname, f)).href),
  )
  assert.deepEqual(slices.flat().sort(), [...scenarios.keys()].sort())
  assert.ok(
    slices.every(slice => slice.length > 0),
    'no part is idle',
  )
})

await defineLoopbackScenarioPart(import.meta.url)
