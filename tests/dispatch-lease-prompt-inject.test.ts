import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  HOST_LEASE_HEADING,
  injectLeaseSectionIntoPrompt,
} from '../scripts/lib/dispatch-lease-prompt-inject.mts'

const brief = [
  '# Stream `demo`',
  '',
  '## Goal',
  'Do the thing.',
  '',
  '## Verification',
  '- `node --test x`',
  '',
].join('\n')

test('brief without a lease section gets the canonical host section, sorted and deduplicated', () => {
  const result = injectLeaseSectionIntoPrompt({
    promptText: brief,
    lease: ['tests/b.test.ts', 'scripts/lib/a.mts', 'tests/b.test.ts'],
    allowKernel: false,
  })
  assert.equal(result.kind, 'injected')
  if (result.kind !== 'injected') return
  assert.ok(result.promptText.startsWith(brief.trimEnd()))
  const section = result.promptText.slice(result.promptText.indexOf(HOST_LEASE_HEADING))
  assert.deepEqual(
    section.split('\n').filter(line => line.startsWith('- ')),
    ['- `scripts/lib/a.mts`', '- `tests/b.test.ts`'],
  )
  assert.doesNotMatch(section, /R3-05/)
  assert.ok(result.promptText.endsWith('\n'))
})

test('allowKernel adds the kernel review note', () => {
  const result = injectLeaseSectionIntoPrompt({
    promptText: brief,
    lease: ['src/server/verify/kernel/x.ts'],
    allowKernel: true,
  })
  assert.equal(result.kind, 'injected')
  if (result.kind === 'injected')
    assert.match(result.promptText, /R3-05 independent kernel review lane/)
})

test('empty lease leaves the prompt byte-identical', () => {
  const withManual = `${brief}\n## Strictly Scoped File Lease\n- \`a.ts\`\n`
  for (const promptText of [brief, withManual]) {
    assert.deepEqual(injectLeaseSectionIntoPrompt({ promptText, lease: [], allowKernel: true }), {
      kind: 'unchanged',
      reason: 'empty_lease',
      promptText,
    })
  }
})

test('matching manual section is replaced in place by the canonical section', () => {
  const promptText = [
    '# Stream',
    '',
    '## Strictly Scoped File Lease (Zero Kernel Files)',
    '- `tests/b.test.ts`',
    '- `scripts/lib/a.mts` (new)',
    '',
    '## Verification',
    '- `node --test tests/b.test.ts`',
    '',
  ].join('\n')
  const result = injectLeaseSectionIntoPrompt({
    promptText,
    lease: ['scripts/lib/a.mts', 'tests/b.test.ts'],
    allowKernel: false,
  })
  assert.equal(result.kind, 'deduplicated')
  if (result.kind !== 'deduplicated') return
  assert.equal(result.replacedSections, 1)
  assert.doesNotMatch(result.promptText, /Zero Kernel Files/)
  assert.equal(result.promptText.split(HOST_LEASE_HEADING).length, 2)
  const host = result.promptText.indexOf(HOST_LEASE_HEADING)
  const verification = result.promptText.indexOf('## Verification')
  assert.ok(host > result.promptText.indexOf('# Stream') && host < verification)
  assert.ok(result.promptText.includes('- `node --test tests/b.test.ts`'))
  assert.match(
    result.promptText,
    /- `tests\/b\.test\.ts`\n\nHARD FENCE: [^\n]*`tests\/parity\/\*\*`/,
  )
  assert.match(result.promptText, /`LEASE_SOFT_HINT_EXTENDED`\)\.\n\n## Verification/)
})

test('a divergent manual section is unioned with the DAG lease as soft hints (no fatal drift)', () => {
  const promptText = [
    '## Strictly Scoped File Lease',
    '- `scripts/lib/a.mts`',
    '- `scripts/dispatch-worker.mjs`',
    '',
    '### Strictly Scoped File Lease (addendum)',
    '- `scripts/lib/a.mts`',
  ].join('\n')
  const result = injectLeaseSectionIntoPrompt({
    promptText,
    lease: ['scripts/lib/a.mts', 'tests/a.test.ts'],
    allowKernel: false,
  })
  assert.equal(result.kind, 'unioned')
  if (result.kind !== 'unioned') return
  assert.equal(result.replacedSections, 2)
  assert.deepEqual(result.dagOnly, ['tests/a.test.ts'])
  assert.deepEqual(result.briefOnly, ['scripts/dispatch-worker.mjs'])
  const union = ['scripts/dispatch-worker.mjs', 'scripts/lib/a.mts', 'tests/a.test.ts']
  assert.deepEqual(result.lease, union)
  assert.equal(result.promptText.split(HOST_LEASE_HEADING).length, 2, 'one canonical section')
  assert.doesNotMatch(result.promptText, /addendum/)
  const bullets = result.promptText.split('\n').filter(line => line.startsWith('- '))
  assert.deepEqual(
    bullets,
    union.map(p => `- \`${p}\``),
  )
  const again = injectLeaseSectionIntoPrompt({
    promptText: result.promptText,
    lease: union,
    allowKernel: false,
  })
  assert.deepEqual(again, {
    kind: 'deduplicated',
    replacedSections: 1,
    promptText: result.promptText,
  })
})

test('lease headings inside fenced code are not treated as manual sections', () => {
  const promptText = `${brief}\n\`\`\`md\n## Strictly Scoped File Lease\n- \`other.ts\`\n\`\`\`\n`
  const result = injectLeaseSectionIntoPrompt({ promptText, lease: ['a.ts'], allowKernel: false })
  assert.equal(result.kind, 'injected')
})

test('blank lease entries fail closed', () => {
  assert.throws(
    () =>
      injectLeaseSectionIntoPrompt({
        promptText: brief,
        lease: ['a.ts', '  '],
        allowKernel: false,
      }),
    /lease entry 1 is blank/,
  )
})
