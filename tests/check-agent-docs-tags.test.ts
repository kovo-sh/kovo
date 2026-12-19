import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { ALLOWED_TAGS, main } from '../scripts/check-agent-docs-tags.ts'

/** The check's CLI entry (`main`, as run-static-checks runs it) over a throwaway `AGENTS.md` + `.agents/rules/x.md`. */
async function runCheck(t: TestContext, agentsMd: string, ruleMd: string) {
  const root = mkdtempSync(join(tmpdir(), 'agent-docs-tags-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.agents', 'rules'), { recursive: true })
  writeFileSync(join(root, 'AGENTS.md'), agentsMd)
  writeFileSync(join(root, '.agents', 'rules', 'x.md'), ruleMd)
  const out = { stdout: '', stderr: '' }
  const log = t.mock.method(console, 'log', (s: string) => (out.stdout += `${s}\n`))
  const error = t.mock.method(console, 'error', (s: string) => (out.stderr += `${s}\n`))
  const status = await main(['--root', root])
  log.mock.restore()
  error.mock.restore()
  return { status, ...out }
}

test('retired Pino text formats (DECISION / HANDOFF-READY) now fail like any historical tag', async t => {
  assert.ok(!ALLOWED_TAGS.has('DECISION') && !ALLOWED_TAGS.has('HANDOFF-READY'))
  const r = await runCheck(t, '# Notes\n\nDECISION: a\n', 'Bare HANDOFF-READY: b here.\n')
  assert.equal(r.status, 1, r.stdout)
  assert.match(r.stderr, /AGENTS\.md:3: historical decision tag `DECISION: a`/)
  assert.match(r.stderr, /\.agents\/rules\/x\.md:1: historical decision tag `HANDOFF-READY: b`/)
})

test('pino XML handoffs, live tags and fenced legacy examples pass', async t => {
  const r = await runCheck(
    t,
    '# Notes\n\n<pino-msg to="coordinator" kind="task">\nShip it\n</pino-msg>\n\nRELEASE: a\n',
    '<pino-decision>keep option a</pino-decision>\n\n```\nDECISION: a\n```\n',
  )
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /agent-docs-tags PASS 2 files/)
})
