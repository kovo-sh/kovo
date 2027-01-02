/**
 * A kovo-dispatch value flag never swallows the next option: `--title --dry-run` once set the title to "--dry-run" and
 * launched for real. `--flag=--value` stays the way to pass a value that starts with `--`, also through the node relay.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  buildRelayRequest,
  rebaseRelayFileArgs,
  RelayRejectError,
} from '../scripts/lib/dispatch-from-node.mts'
import { parseDispatchArgs } from '../scripts/lib/kovo-dispatch-args.mts'
import { parseAppendArgs } from '../scripts/lib/kovo-dispatch-dag-append-args.mts'
import { KovoDispatchUsageError } from '../scripts/lib/kovo-dispatch-results.mjs'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const DISPATCH = join(import.meta.dirname, '..', 'scripts', 'kovo-dispatch.mjs')
const root = mkdtempSync(join(tmpdir(), 'strict-values-'))
after(() => rmSync(root, { recursive: true, force: true }))
const brief = join(root, 'brief.md')
writeFileSync(brief, '# Task\n\nAdd a small helper.\n')

const JOB = ['--stream', 's1', '--prompt-file', brief, '--mode', 'research']
const parse = (...extra: string[]) => parseDispatchArgs([...JOB, ...extra], { cwd: root })
const usageError = (message: RegExp) => (err: unknown) => {
  assert.ok(err instanceof KovoDispatchUsageError, String(err))
  assert.match(err.message, message)
  return true
}

describe('kovo-dispatch value flags', () => {
  it('refuse a following option as the value and name the inline form', () => {
    assert.throws(
      () => parse('--title', '--dry-run'),
      usageError(/^--title requires a value, got option "--dry-run" .*--title=<value>/),
    )
    for (const flag of ['--why', '--target-branch', '--lease', '--timeout-sec', '--pool'])
      assert.throws(
        () => parse(flag, '--dry-run'),
        usageError(new RegExp(`^${flag} requires a value, got option`)),
      )
  })

  it('refuse a missing value at the end of argv', () => {
    assert.throws(() => parse('--title'), usageError(/^--title requires a value$/))
  })

  it('accept an inline value that starts with "--", and still read the options after it', () => {
    const opts = parse('--title=--literal', '--dry-run')
    assert.equal(opts.jobs[0].title, '--literal')
    assert.equal(opts.dryRun, true)
  })

  it('accept a separate value, also one with a single leading dash', () => {
    assert.equal(parse('--title', 'Plain title').jobs[0].title, 'Plain title')
    assert.equal(parse('--title', '-x').jobs[0].title, '-x')
  })

  it('the real CLI exits 2 on --title --dry-run', () => {
    const r = spawnSync(process.execPath, [DISPATCH, ...JOB, '--title', '--dry-run'], {
      cwd: root,
      env: hermeticHostEnv(join(root, 'host')),
      encoding: 'utf8',
    })
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /--title requires a value, got option "--dry-run"/)
  })
})

describe('the other readers of the same argv', () => {
  it('--append follows the same rule', () => {
    const append = (...extra: string[]) =>
      parseAppendArgs(['--append', 'latest', ...JOB, ...extra], KovoDispatchUsageError)
    assert.throws(
      () => append('--title', '--dry-run'),
      usageError(/^--title requires a value, got option/),
    )
    assert.throws(() => append('--title'), usageError(/^--title requires a value$/))
    const out = append('--title=--literal', '--dry-run')
    assert.equal(out.single.title, '--literal')
    assert.equal(out.dryRun, true)
  })

  it('the node relay refuses a swallowed option and hands the host an inline "--" value it accepts', () => {
    const relay = (...extra: string[]) =>
      buildRelayRequest([...JOB, ...extra], {
        cwd: root,
        env: { KOVO_ROOM_ID: 'room-a' },
        node: 'node-a',
      }).request
    assert.throws(() => relay('--title', '--dry-run'), RelayRejectError)
    assert.throws(() => relay('--dry-run=--x'), RelayRejectError)
    const req = relay('--title=--literal', '--why=plain')
    for (const f of req.files) writeFileSync(join(root, f.name), f.content)
    const { argv } = rebaseRelayFileArgs(req, root, name => name)
    const [job] = parseDispatchArgs(argv, { cwd: root }).jobs
    assert.equal(job.title, '--literal')
    assert.equal(job.why, 'plain')
  })
})
