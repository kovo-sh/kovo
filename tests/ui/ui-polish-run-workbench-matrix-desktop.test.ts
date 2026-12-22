// Run Workbench stress-view matrix, desktop shard: every seeded stress view (overview, workers, inspectors, graph,
// findings, traffic drawer, activity, queue, consent, empty run) at 1280×720 and 1440×900 in light + dark, asserting zero
// horizontal overflow, unclipped controls and the shared layout gates. Split from ui-polish-run-workbench.test.ts so
// CI shards run the matrix in parallel; harness: tests/helpers/run-workbench-harness.ts.
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { Page } from '@playwright/test'
import {
  CI_MULT,
  COMBOS,
  comboName,
  isNarrow,
  stressViewOffenders,
  useRunWorkbenchHarness,
} from '../helpers/run-workbench-harness.ts'
import { assertLayoutGates } from './_gates.ts'

const layoutCheckpoint = (page: Page, label: string): Promise<void> =>
  assertLayoutGates(page, { label })

describe('Run workbench stress-view matrix — desktop (Playwright)', () => {
  const h = useRunWorkbenchHarness()

  // Each combo opens a fresh browser context per view against the read-only seeded run, so the size/theme
  // combos run concurrently; the page-error check below runs after all of them settle.
  describe('size × theme stress views', { concurrency: true }, () => {
    for (const combo of COMBOS.filter(c => !c.reduced && !isNarrow(c))) {
      it(
        `stress views keep zero horizontal overflow and unclipped controls at ${comboName(combo)}`,
        { timeout: 240_000 * CI_MULT },
        async t => {
          const seeded = h.seeded
          if (h.skip || !seeded) {
            t.skip(h.skip ?? 'not seeded')
            return
          }
          assert.deepEqual(
            await stressViewOffenders(h, seeded, combo, layoutCheckpoint),
            [],
            comboName(combo),
          )
        },
      )
    }
  })

  it('no page errors across the desktop stress views', t => {
    if (h.skip) {
      t.skip(h.skip)
      return
    }
    assert.deepEqual(h.pageErrors, [])
  })
})
