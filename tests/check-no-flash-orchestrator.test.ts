import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CHECK = 'scripts/check-no-flash-orchestrator.mts'

function fixture(t: TestContext, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-orchestrator-check-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.agents'))
  mkdirSync(join(root, 'scripts'))
  for (const [path, content] of Object.entries(files)) {
    const file = join(root, path)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, content)
  }
  return root
}

function run(root: string) {
  const result = spawnSync(process.execPath, [CHECK, '--root', root], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  })
  assert.ifError(result.error)
  return result
}

test('rejects affirmative council and orchestrator configurations with exact file and line', t => {
  const doc = '.agents/skills/example/SKILL.md'
  const script = 'scripts/lib/template.mts'
  const root = fixture(t, {
    [doc]: '# Council spec\n\n### Configuration\n\n**Model:** "flash"\n',
    [script]: [
      'invoke_subagent({',
      '  model: "flash_lite",',
      '})',
      '',
      'const auditModel = "flash"',
      'const command = `workflow --model=flash_lite`',
      'const settings = { orchestrator: "flash" }',
    ].join('\n'),
  })
  const result = run(root)
  assert.equal(result.status, 1, result.stderr)
  assert.deepEqual(
    result.stderr
      .trim()
      .split('\n')
      .map(line => line.split(': ').at(0)),
    [`${doc}:5`, `${script}:2`, `${script}:5`, `${script}:6`, `${script}:7`],
  )
})

test('accepts prohibitions, verification-only references, and files outside the scan', t => {
  const root = fixture(t, {
    '.agents/rules/models.md': [
      'NEVER use `flash` as orchestrator — use `inherit` / Gemini Neon High.',
      'Council policy forbids `flash_lite`.',
      'Do not pass `flash` to `invoke_subagent`.',
      'Council model: `flash` is forbidden.',
      'Never use Flash for the council; use Flash for verification.',
      'Use DeepSeek Flash for verification after the council lands.',
      'Coordinator model: inherit.',
    ].join('\n'),
    [CHECK]: 'const orchestratorModel = "flash"',
    'scripts/guard.test.mts': 'const orchestratorModel = "flash"',
    'scripts/__tests__/fixture.js': 'const orchestratorModel = "flash"',
    'tests/models.test.ts': 'const orchestratorModel = "flash"',
    'scripts/example.md': 'Council model: flash',
  })
  const result = run(root)
  assert.equal(result.status, 0, result.stderr)
})

test('a prohibition on the same line does not hide an affirmative setting', t => {
  const root = fixture(t, {
    '.agents/rules/models.md': 'Never use flash for the council; use flash_lite for the council.',
  })
  const result = run(root)
  assert.equal(result.status, 1, result.stderr)
  assert.match(result.stderr, /^\.agents\/rules\/models\.md:1:/)
})

test('the current repository passes', () => {
  const result = run(REPO_ROOT)
  assert.equal(result.status, 0, result.stderr)
})
