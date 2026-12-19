/**
 * pmr-8819be5eb45d: a raw `.body` read whose receiver type reaches the `bodyTruncated` declaration only through an
 * intermediate module (an imported state interface holding the marked response) must still count. With `noResolve`,
 * a module left out of the typed program erased the receiver to an error type and silenced the ratchet.
 * Real-process run of the checker against a hermetic (non-git) fixture tree.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'

const CHECKER = resolve(import.meta.dirname, '../scripts/check-adt-boundary-bans.mts')

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    const path = join(root, rel)
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, text)
  }
}

function seededBaseline(files: Record<string, string>): Record<string, number> {
  const root = mkdtempSync(join(tmpdir(), 'adt-bans-transitive-'))
  try {
    writeTree(root, files)
    const env = { ...process.env, KOVO_GATE_BASE_REF: '' }
    const run = spawnSync(process.execPath, [CHECKER, '--root', root, '--write-baseline'], {
      encoding: 'utf8',
      env,
    })
    assert.equal(run.status, 0, run.stderr)
    const written = readFileSync(join(root, 'scripts/check-adt-boundary-bans.mts'), 'utf8')
    const block = written.slice(written.lastIndexOf('/* ADT boundary bans baseline\n') + 30, -4)
    return (JSON.parse(block) as { files: Record<string, number> }).files
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const READER = [
  "import type { State } from './state.ts'",
  'export const read = (s: State): string => s.response.body',
  '',
].join('\n')
const STATE = [
  "import type { Raw } from './types.ts'",
  'export interface State { response: Raw }',
  '',
].join('\n')

test('a body read typed through an intermediate state module is a raw-body-truncated-bypass hit', () => {
  const files = seededBaseline({
    'src/server/x/types.ts': 'export interface Raw { body: string; bodyTruncated: boolean }\n',
    'src/server/x/state.ts': STATE,
    'src/server/x/reader.ts': READER,
  })
  assert.deepEqual(files, { 'src/server/x/reader.ts': 1 })
})

test('clean twin: the same chain over a response without a truncation marker stays quiet', () => {
  const files = seededBaseline({
    'src/server/x/types.ts': 'export interface Raw { body: string }\n',
    'src/server/x/other.ts': 'export interface Marked { body: string; bodyTruncated: boolean }\n',
    'src/server/x/state.ts': STATE,
    'src/server/x/reader.ts': READER,
  })
  assert.deepEqual(files, {})
})

const TYPES = 'export interface Raw { body: string; bodyTruncated: boolean }\n'

test('a lossless carry (body with the same receiver cut flag) is quiet; a carry with another flag still counts', () => {
  const files = seededBaseline({
    'src/server/x/types.ts': TYPES,
    'src/server/x/carry.ts': [
      "import type { Raw } from './types.ts'",
      'export const carry = (r: Raw): Raw => ({ body: r.body, bodyTruncated: r.bodyTruncated })',
      '',
    ].join('\n'),
    'src/server/x/mixed.ts': [
      "import type { Raw } from './types.ts'",
      'export const mix = (a: Raw, b: Raw): Raw => ({ body: a.body, bodyTruncated: b.bodyTruncated })',
      'export const drop = (r: Raw) => ({ body: r.body })',
      '',
    ].join('\n'),
  })
  assert.deepEqual(files, { 'src/server/x/mixed.ts': 2 })
})
