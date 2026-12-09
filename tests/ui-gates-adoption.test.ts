import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

const UI_DIR = join('tests', 'ui')
const GATES_FILE = join(UI_DIR, '_gates.ts')
const ADOPTS_GATES = /import\s*\{[^}]*\bassertLayoutGates\b[^}]*\}\s*from\s*'\.\/_gates\.ts'/
const DRIVES_BROWSER_PAGES = /from '@playwright\/test'|\bchromium\b/

/**
 * Frozen baseline of Playwright UI test files that predate the shared layout gates. Shrink-only:
 * adopt `assertLayoutGates` in a file, then delete its entry here. Never add entries.
 */
const LEGACY_UNADOPTED = [
  'dual-role-auditor-ui.test.ts',
  'e2e-findings-ux.test.ts',
  'e2e-needs-review-ux.test.ts',
  'e2e-telemetry-consent-ui.test.ts',
  'e2e-v9-realistic-blackbox.test.ts',
  'finding-proof-trust.test.ts',
  'fix-browser-signin.test.ts',
  'fix-project-tabs.test.ts',
  'no-model-scan-gate.test.ts',
  'overview-report-consistency.test.ts',
  'persona-guided-capture.test.ts',
  'r2-ws2-proto-pollute.test.ts',
  'ui-github-inline-onboard.test.ts',
  'ui-polish-foundation.test.ts',
  'ui-polish-projects.test.ts',
  'ui-polish-run-workbench.test.ts',
  'ux-approval-scopes.test.ts',
  'ux-fonts-hydration-dialog.test.ts',
  'ux-inventory-batch.test.ts',
  'ux-mobile-run-workflow-report.test.ts',
  'ux-shell-projects-setup.test.ts',
  'ux-workflow-list.test.ts',
  'workflow-live-transcript.test.ts',
] as const

const readUi = (name: string): string => readFileSync(join(UI_DIR, name), 'utf8')
const uiTestFiles = readdirSync(UI_DIR)
  .filter(name => name.endsWith('.test.ts'))
  .sort()

describe('shared Playwright layout gates adoption', () => {
  it('keeps the legacy baseline sorted and duplicate-free', () => {
    assert.deepEqual([...LEGACY_UNADOPTED], [...new Set(LEGACY_UNADOPTED)].sort())
  })

  it('requires every non-baseline browser journey file to import assertLayoutGates', () => {
    const required = uiTestFiles.filter(
      name =>
        !(LEGACY_UNADOPTED as readonly string[]).includes(name) &&
        DRIVES_BROWSER_PAGES.test(readUi(name)),
    )
    const unadopted = required.filter(name => !ADOPTS_GATES.test(readUi(name)))
    assert.deepEqual(
      unadopted,
      [],
      `UI journey files must \`import { assertLayoutGates } from './_gates.ts'\` and call it at page checkpoints: ${unadopted.join(', ')}`,
    )
  })

  it('only lets the legacy baseline shrink', () => {
    for (const name of LEGACY_UNADOPTED) {
      assert.ok(
        existsSync(join(UI_DIR, name)),
        `tests/ui/${name} no longer exists: delete its LEGACY_UNADOPTED entry in tests/ui-gates-adoption.test.ts`,
      )
      assert.ok(
        !ADOPTS_GATES.test(readUi(name)),
        `tests/ui/${name} now adopts assertLayoutGates: delete its LEGACY_UNADOPTED entry in tests/ui-gates-adoption.test.ts`,
      )
    }
  })

  it('golden journeys run the shared layout gates', () => {
    const journeys = readUi('e2e-ui-journeys.test.ts')
    assert.match(journeys, ADOPTS_GATES)
    const checkpoints = journeys.match(/await assertLayoutGates\(/g) ?? []
    assert.ok(checkpoints.length >= 4, 'golden journeys must call assertLayoutGates at checkpoints')
    assert.doesNotMatch(
      journeys,
      /function assertNoPageOverflow\b/,
      'the local overflow helper is replaced by the shared gates',
    )
  })

  it('the gates helper covers overflow, clipping, fold, and raw nullish interpolation', () => {
    const gates = readFileSync(GATES_FILE, 'utf8')
    assert.match(gates, /export async function assertLayoutGates\(/)
    for (const needle of [
      'scrollWidth',
      'scrollHeight',
      'innerHeight',
      'undefined|null|NaN',
      'aria-label',
      "'title'",
      '[role=status]',
    ]) {
      assert.ok(gates.includes(needle), `tests/ui/_gates.ts must check ${needle}`)
    }
    const rawContainers = /RAW_CONTAINERS =\s*'([^']*)'/.exec(gates)?.[1]?.split(/,\s*/) ?? []
    for (const container of ['pre', 'code', 'textarea', 'input', '[data-raw-text]']) {
      assert.ok(
        rawContainers.includes(container),
        `tests/ui/_gates.ts must exempt raw ${container} content`,
      )
    }
  })
})
