/**
 * Headless AgY `--mode research` permissions (scripts/lib/dispatch-agy.mts): research passes session-scoped
 * read-only `--settings` (allow read / search tools, deny write / edit / shell tools) with no `--mode plan` (a no-op
 * under `--disable-slash-commands`) and never `--dangerously-skip-permissions`; an empty response carrying
 * `denied_actions` surfaces as `agy-permission-denied:<actions>` instead of an opaque `agy-no-result`. The stub `agy`
 * below emulates headless auto-denial (a `read_file` not allow-listed by `--settings` is denied) as a real process.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as agy from '../scripts/lib/dispatch-agy.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH_AGY = join(REPO_ROOT, 'scripts', 'lib', 'dispatch-agy.mts')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const DENIED_DOC = {
  status: 'SUCCESS',
  response: '',
  denied_actions: [{ action: 'read_file', display_name: 'ReadFile' }],
}

/** Stub agy: logs its argv, then answers like headless agy 1.5.30 given the `--settings` it received. */
function stubAgy() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-agy-research-')))
  roots.push(root)
  const wt = join(root, 'wt')
  mkdirSync(wt)
  writeFileSync(join(root, 'brief.md'), 'Read README.md and summarize it.\n')
  const bin = join(root, 'agy')
  writeFileSync(
    bin,
    `#!/usr/bin/env node
const fs = require('node:fs')
const argv = process.argv.slice(2)
fs.appendFileSync(process.env.FAKE_AGY_LOG, JSON.stringify(argv) + '\\n')
const at = argv.indexOf('--settings')
const allow = at < 0 ? [] : JSON.parse(argv[at + 1]).permissions.allow
const skip = argv.includes('--dangerously-skip-permissions')
const doc = skip || allow.includes('read_file')
  ? { status: 'SUCCESS', response: 'RESEARCH OK', denied_actions: [] }
  : ${JSON.stringify(DENIED_DOC)}
process.stdout.write(JSON.stringify(doc))
`,
  )
  chmodSync(bin, 0o755)
  const env = {
    ...process.env,
    KOVO_DISPATCH_AGY_BIN: bin,
    FAKE_AGY_LOG: join(root, 'agy.log'),
    KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
  }
  const calls = () =>
    readFileSync(env.FAKE_AGY_LOG, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as string[])
  return { root, wt, bin, env, brief: join(root, 'brief.md'), calls }
}

const base = { model: 'gemini-4-neon', effort: 'high', printTimeoutSec: 60, prompt: 'P' }
const settingsOf = (argv: string[]) => {
  const at = argv.indexOf('--settings')
  assert.ok(at >= 0, 'research passes --settings')
  return JSON.parse(argv[at + 1]) as { permissions: { allow: string[]; deny: string[] } }
}

describe('agy --mode research read-only permissions', () => {
  it('buildAgyArgv: research carries read-only --settings, no --mode, never skip-permissions', () => {
    const argv = agy.buildAgyArgv({ ...base, mode: 'research' })
    assert.ok(!argv.includes('--dangerously-skip-permissions'))
    assert.ok(!argv.includes('--mode'), '--mode plan is a no-op under --disable-slash-commands')
    assert.ok(argv.includes('--disable-slash-commands'))
    assert.equal(argv.at(-1), '--print=P')
    const { allow, deny } = settingsOf(argv).permissions
    for (const tool of ['read_file', 'grep_search', 'find_by_name', 'list_dir'])
      assert.ok(allow.includes(tool), tool)
    for (const tool of ['write_file', 'replace', 'run_shell_command', 'run_command'])
      assert.ok(deny.includes(tool), tool)
    assert.deepEqual(
      allow.filter(t => deny.includes(t)),
      [],
      'no tool is both allowed and denied',
    )
    for (const mode of ['ops', 'implement', 'review']) {
      const unattended = agy.buildAgyArgv({ ...base, mode })
      assert.ok(unattended.includes('--dangerously-skip-permissions'), mode)
      assert.ok(!unattended.includes('--settings'), mode)
    }
  })

  it('parseAgyJsonOutput: empty response + denied_actions -> agy-permission-denied:<actions>', () => {
    const denied = agy.parseAgyJsonOutput(JSON.stringify(DENIED_DOC))
    assert.equal(denied.error, 'agy-permission-denied:read_file')
    assert.equal(denied.text, null)
    const many = agy.parseAgyJsonOutput(
      JSON.stringify({
        response: '',
        denied_actions: [
          { action: 'read_file' },
          { display_name: 'Run Cmd' },
          { action: 'read_file' },
        ],
      }),
    )
    assert.equal(many.error, 'agy-permission-denied:read_file,Run_Cmd')
    const answered = agy.parseAgyJsonOutput(
      JSON.stringify({ response: 'partial answer', denied_actions: [{ action: 'run_command' }] }),
    )
    assert.equal(answered.error, null, 'a real answer stays a success')
    assert.equal(answered.text, 'partial answer')
    assert.equal(agy.parseAgyJsonOutput(JSON.stringify({ response: '' })).error, null)
  })

  it('real process: research worker passes --settings agy accepts and returns the answer', async () => {
    const { wt, env, calls } = stubAgy()
    const res = await agy.runAgyWorker({
      mode: 'research',
      model: 'neon',
      worktree: wt,
      prompt: 'Read README.md.',
      stream: 'agy-research-ok',
      env,
    })
    assert.equal(res.exitCode, 0, String(res.reason))
    assert.equal(res.text, 'RESEARCH OK')
    const [argv] = calls()
    assert.ok(settingsOf(argv).permissions.allow.includes('read_file'))
    assert.ok(!argv.includes('--dangerously-skip-permissions'))
  })

  it('real process: review CLI surfaces agy-permission-denied:read_file, not agy-no-result', () => {
    const { root, wt, env, brief, bin } = stubAgy()
    // A shim that always denies read_file, as headless agy does without a matching allow rule.
    writeFileSync(
      bin,
      `#!/usr/bin/env node\nprocess.stdout.write(${JSON.stringify(JSON.stringify(DENIED_DOC))})\n`,
    )
    const r = spawnSync(
      process.execPath,
      [DISPATCH_AGY, 'review', '--model', 'neon', '--expected-model', 'gemini-4-neon-high'].concat([
        '--worktree',
        wt,
        '--prompt-file',
        brief,
      ]),
      { cwd: root, encoding: 'utf8', env, timeout: 15_000 },
    )
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stderr, / status=error exit=1 .* reason=agy-permission-denied:read_file /)
    assert.doesNotMatch(r.stderr, /agy-no-result/)
  })
})
