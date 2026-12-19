import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  formatInjectedRulesSection,
  selectMatchingRuleFiles,
} from '../scripts/lib/dispatch-lease-rules.mts'

const scratch = fileURLToPath(new URL('../.kovo', import.meta.url))
const ui = '.agents/rules/ui-visual-qa.md'
const telemetry = '.agents/rules/telemetry-privacy.md'
const kernel = '.agents/rules/r3-05-kernel-review.md'
const heading = '## Applicable Repo Rules (.agents/rules/)'

function fixture(t: TestContext) {
  mkdirSync(scratch, { recursive: true })
  const root = mkdtempSync(join(scratch, 'dispatch-lease-rules-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  return { repo }
}

function writeRules(repo: string) {
  mkdirSync(join(repo, '.agents/rules'), { recursive: true })
  writeFileSync(
    join(repo, ui),
    [
      '---',
      'trigger: glob',
      `globs: ["src/components/**", 'src/app.css']`,
      'description: Visual QA',
      '---',
      '# Visual QA',
      'Inspect both viewport sizes.',
      '',
    ].join('\n'),
  )
  writeFileSync(
    join(repo, telemetry),
    [
      '---',
      'trigger: glob',
      'globs:',
      '  - src/server/orchestration/telemetry/**',
      '  - "src/server/telemetry-hooks.ts" # Legacy entry point',
      'description: Telemetry privacy',
      '---',
      '# Telemetry Privacy',
      'Preserve opt-in consent.',
      '',
    ].join('\r\n'),
  )
  writeFileSync(
    join(repo, kernel),
    [
      '---',
      'trigger: glob',
      'globs: [src/server/kernel/**]',
      'description: Kernel review',
      '---',
      '# Kernel Review',
      'Request independent review.',
      '',
    ].join('\n'),
  )
}

test('selects sorted rule files by lease intersection and kernel opt-in', t => {
  const { repo } = fixture(t)
  const rules = (opts: Parameters<typeof selectMatchingRuleFiles>[1]) =>
    selectMatchingRuleFiles(repo, opts)
  const paths = (opts: Parameters<typeof selectMatchingRuleFiles>[1]) =>
    rules(opts).map(rule => rule.relPath)

  assert.deepEqual(paths({ lease: ['src/components/foo.tsx'] }), [])
  writeRules(repo)
  assert.deepEqual(paths({ lease: ['src/components/foo.tsx'] }), [ui])
  assert.deepEqual(paths({ lease: ['src/components/**', 'src/components/*.tsx', 'src/app.css'] }), [
    ui,
  ])
  assert.deepEqual(paths({ lease: ['src/components-extra/**', 'scripts/foo.mts'] }), [])
  assert.deepEqual(paths({ lease: ['src/server/kernel/foo.ts'] }), [kernel])
  assert.deepEqual(paths({ lease: ['src/server/*hooks.ts'] }), [telemetry])
  assert.deepEqual(paths({ kernelReview: true }), [kernel])
  assert.deepEqual(paths({ allowKernel: true, lease: ['src/**'] }), [kernel, telemetry, ui])
  for (const mode of ['research', 'ops', 'review']) {
    assert.deepEqual(paths({ lease: ['src/**'], kernelReview: true, mode }), [])
  }
  assert.equal(formatInjectedRulesSection([]), '')
  const section = formatInjectedRulesSection(rules({ lease: ['src/components/foo.tsx'] }))
  assert.ok(section.startsWith(heading))
  assert.ok(section.includes('Inspect both viewport sizes.'))
  assert.ok(!section.includes('trigger: glob'))
})
