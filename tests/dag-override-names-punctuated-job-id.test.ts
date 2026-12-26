/**
 * The manifest id grammar allows a job id ending in `.` or `-`; an `--allow-deep-dag` reason must be able to name it,
 * and the printed fix must pass when pasted. The first case spawns the real dispatcher (`--validate`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type DagParallelismGate,
  analyzeDagCriticalPath,
  dagParallelismGate,
} from '../scripts/lib/dag-parallelism-lint.mts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const dir = mkdtempSync(join(tmpdir(), 'dag-punct-id-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const chain = (ids: string[]) =>
  ids.map((id, i) => ({
    id,
    kind: 'cmd' as const,
    cmd: 'true',
    dependsOn: i ? [ids[i - 1]!] : [],
  }))
const gate = (ids: string[], reason: string): DagParallelismGate =>
  dagParallelismGate(analyzeDagCriticalPath(chain(ids)), reason)
const missing = (g: DagParallelismGate): string | undefined => {
  assert.equal(g.kind, 'reject')
  return /; missing (.*)\n/.exec(g.kind === 'reject' ? g.message : '')?.[1]
}

describe('a deep-DAG override names job ids ending in punctuation', () => {
  it('accepts the named ids and the pasted fix through the real dispatcher; rejects an omitted id', () => {
    const path = join(dir, 'deep.json')
    const jobs = chain(['a', 'b-', 'c.', 'd']).map(({ kind: _kind, ...j }) => j)
    writeFileSync(path, JSON.stringify(jobs))
    const validate = (reason: string) =>
      spawnSync(
        process.execPath,
        [
          join(REPO, 'scripts/kovo-dispatch.mjs'),
          '--validate',
          '--dag',
          path,
          '--allow-deep-dag',
          reason,
        ],
        {
          cwd: REPO,
          env: { PATH: process.env.PATH ?? '', HOME: dir, KOVO_POOL_OFF: '1' },
          encoding: 'utf8',
        },
      )
    const ok = validate('a, b-, c., d: justified serial cutover')
    assert.equal(ok.status, 0, ok.stderr)

    const omitted = validate('a, d: justified serial cutover')
    assert.equal(omitted.status, 2, omitted.stderr)
    assert.match(omitted.stderr, /must name every job it overrides; missing b-, c\./)
    const fixed = /"allowDeepDagReason": ("(?:[^"\\]|\\.)*")/.exec(
      JSON.parse(omitted.stdout).errors[0].message,
    )
    assert.ok(fixed, omitted.stdout)
    const pasted = validate(JSON.parse(fixed[1]!) as string)
    assert.equal(pasted.status, 0, pasted.stderr)
  })

  it('still ignores sentence punctuation around a plain id', () => {
    assert.equal(
      gate(['a', 'b', 'c', 'd'], 'serial cutover of -a-, b..., c- and d.').kind,
      'override',
    )
  })

  it('never lets one job id stand in for its punctuated sibling', () => {
    const ids = ['a', 'a-', 'c', 'd']
    assert.equal(missing(gate(ids, 'a-, c, d: serial cutover')), 'a')
    assert.equal(missing(gate(ids, 'a, c, d: serial cutover')), 'a-')
    assert.equal(gate(ids, 'a, a-, c, d: serial cutover').kind, 'override')
    assert.equal(missing(gate(['a', 'b', 'c', 'd'], 'a-2, b, c, d: scan')), 'a')
  })
})
