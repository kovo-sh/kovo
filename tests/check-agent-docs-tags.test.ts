/**
 * Agent-docs historical decision-tag ban (`scripts/check-agent-docs-tags.ts`): the real corpus is clean,
 * re-introduced `TAG: x` shorthand outside code fences fails closed with exact `file:line` diagnostics, and live
 * prompt tags, mixed-case commit trailers and fenced examples pass. Covers the real CLI process and the
 * worker-gate registration on both the docs-only fast lane and the full gate.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { checkAgentDocsTags, main, scanMarkdown } from '../scripts/check-agent-docs-tags.ts'
import {
  parseStaticCheckSpecs,
  specId,
  supportsInProcess,
} from '../scripts/lib/static-check-specs.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-agent-docs-tags.ts')

function tempRepo(t: { after: (fn: () => void) => void }, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'agent-docs-tags-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries({ 'AGENTS.md': '# Notes\n', ...files })) {
    const path = join(root, rel)
    mkdirSync(join(path, '..'), { recursive: true })
    writeFileSync(path, body)
  }
  return root
}

test('the real AGENTS.md + .agents/** corpus has zero historical decision tags', () => {
  const report = checkAgentDocsTags()
  assert.equal(report.ok, true, report.errors.join('\n'))
  assert.ok(report.filesScanned > 1)
})

test('a re-introduced tag outside fences fails closed with exact file:line diagnostics', t => {
  const root = tempRepo(t, {
    '.agents/rules/x.md': '# Rule\n\nFollow FOO-BAR: a here.\nInline `SPEED-RULES: b` too.\n',
    '.agents/skills/s/SKILL.md': 'ok\n',
    'AGENTS.md': '# Notes\n\nPer X-ACTION: c we merged.\n',
  })
  const report = checkAgentDocsTags(root)
  assert.equal(report.ok, false)
  assert.deepEqual(
    report.hits.map(h => `${h.file}:${h.line} ${h.tag}`),
    [
      'AGENTS.md:3 X-ACTION: c',
      `${join('.agents', 'rules', 'x.md')}:3 FOO-BAR: a`,
      `${join('.agents', 'rules', 'x.md')}:4 SPEED-RULES: b`,
    ],
  )
  assert.match(report.errors[0]!, /^AGENTS\.md:3: historical decision tag `X-ACTION: c`/)
})

test('trailers, live prompt tags and fenced examples pass', t => {
  const body = [
    'Reviewed-by: claude-opus-5-5',
    'Kernel-cosmetic: a',
    'Verdict-flip: b',
    'Expedited-kernel-fix: c',
    'Post-review: d',
    'Closes-post-review: a',
    'Agent-docs-author: a',
    'DECISION: a (ship) | b (wait)',
    'RELEASE: a (rc) | b (patch)',
    'RELEASE-FOLLOWUP: a (hotfix) | b (prerelease)',
    'HANDOFF-READY: a',
    'ACTION: b',
    '```text',
    'SPEED-RULES: a',
    '```',
    '   ~~~~',
    'OLD-TAG: c',
    '   ~~~~',
    '- item:',
    '     ```bash',
    '     LEGACY-TAG: d',
    '     ```',
    'NOTATAG: e and LOW: a are not decision shorthand',
  ].join('\n')
  const { hits, unclosedFenceLine } = scanMarkdown('doc.md', body)
  assert.deepEqual(hits, [])
  assert.equal(unclosedFenceLine, null)
})

test('a shorter or mismatched closing fence keeps the block open; an unclosed fence fails closed', t => {
  const body = '````\n```\n~~~\nIN-FENCE: a\n````\nOUT-FENCE: b\n'
  assert.deepEqual(
    scanMarkdown('d.md', body).hits.map(h => h.line),
    [6],
  )
  const root = tempRepo(t, { '.agents/rules/open.md': 'ok\n```\nHIDDEN-TAG: a\n' })
  const report = checkAgentDocsTags(root)
  assert.equal(report.ok, false)
  assert.deepEqual(report.errors, [
    `${join('.agents', 'rules', 'open.md')}:2: unclosed code fence hides the rest of the file from the tag scan`,
  ])
})

test('missing AGENTS.md or .agents tree fails closed instead of throwing', t => {
  const noAgentsDir = tempRepo(t, {})
  assert.match(checkAgentDocsTags(noAgentsDir).errors.join('\n'), /cannot read .*\.agents/)
  const noAgentsMd = mkdtempSync(join(tmpdir(), 'agent-docs-tags-nomd-'))
  t.after(() => rmSync(noAgentsMd, { recursive: true, force: true }))
  mkdirSync(join(noAgentsMd, '.agents'))
  const report = checkAgentDocsTags(noAgentsMd)
  assert.equal(report.ok, false)
  assert.match(report.errors.join('\n'), /cannot read AGENTS\.md/)
})

test('main() returns 0/1 and rejects a bare --root', async t => {
  const good = tempRepo(t, { '.agents/rules/r.md': 'ok\n' })
  const origLog = console.log
  const origErr = console.error
  console.log = () => {}
  console.error = () => {}
  try {
    assert.equal(await main(['--root', good]), 0)
    assert.equal(await main(['--root']), 1)
  } finally {
    console.log = origLog
    console.error = origErr
  }
})

test('real CLI process: exit 0 on a clean tree, exit 1 with file:line on a re-introduced tag', t => {
  const good = tempRepo(t, { '.agents/rules/r.md': 'DECISION: a (x) | b (y)\n' })
  const pass = spawnSync(process.execPath, [SCRIPT, '--root', good], {
    encoding: 'utf8',
    timeout: 5_000,
  })
  assert.equal(pass.status, 0, pass.stderr)
  assert.match(pass.stdout, /agent-docs-tags PASS 2 files/)
  const bad = tempRepo(t, { '.agents/skills/s/SKILL.md': '# S\n\nUse FOO-BAR: a.\n' })
  const fail = spawnSync(process.execPath, [SCRIPT, '--root', bad, '--json'], {
    encoding: 'utf8',
    timeout: 5_000,
  })
  assert.equal(fail.status, 1)
  const json = JSON.parse(fail.stderr) as { hits: { file: string; line: number }[] }
  assert.deepEqual(
    json.hits.map(h => `${h.file}:${h.line}`),
    [`${join('.agents', 'skills', 's', 'SKILL.md')}:3`],
  )
})

test('worker-gate registers the tag ban in doc hygiene for the docs-only lane and the full gate', () => {
  const gate = readFileSync(join(REPO_ROOT, 'scripts', 'worker-gate.sh'), 'utf8')
  const hygiene = /doc_hygiene_checks_declare\(\) \{[\s\S]*?\n\}/.exec(gate)?.[0] ?? ''
  assert.match(hygiene, /node scripts\/check-agent-docs-tags\.ts/)
  const res = spawnSync(
    'bash',
    [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-static-checks'],
    { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 },
  )
  assert.equal(res.status, 0, res.stderr)
  const spec = parseStaticCheckSpecs(res.stdout).find(s => specId(s) === 'check-agent-docs-tags')
  assert.ok(spec, 'check-agent-docs-tags must be registered in worker-gate.sh')
  assert.ok(supportsInProcess(readFileSync(join(REPO_ROOT, spec.script), 'utf8')))
})
