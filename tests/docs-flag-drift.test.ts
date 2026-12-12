/**
 * check-docs-flag-drift.mts: every kovo-dispatch `--flag` documented in .agents/room-skills/**.md
 * exists in `kovo-dispatch.mjs --help`. Pure extractor units, the live repo, and the real CLI
 * end to end against a hermetic temp fixture repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as mod from '../scripts/check-docs-flag-drift.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(REPO_ROOT, 'scripts', 'check-docs-flag-drift.mts')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const doc = (text: string) =>
  mod.extractDocumentedDispatchFlags([{ file: 'x.md', text }]).map(d => `${d.line}:${d.flag}`)

describe('extractHelpFlags', () => {
  it('collects every --flag and expands a hyphen-stem alternation', () => {
    const flags = mod.extractHelpFlags(
      '  --stream <name>  x\n  [--dry-run [--json]]\n  research/ops need --allow-gemini-research|ops (x)\n',
    )
    for (const f of [
      '--stream',
      '--dry-run',
      '--json',
      '--allow-gemini-research',
      '--allow-gemini-ops',
    ]) {
      assert.ok(flags.has(f), f)
    }
    assert.equal(flags.has('--<flag>'), false)
  })

  it('parser aliases come from parseDispatchArgs only', () => {
    const src = [
      "function other(flag) { if (flag === '--internal') return 1 }",
      'export function parseDispatchArgs(argv) {',
      "  if (flag === '--batch') x()",
      '}',
      '',
    ].join('\n')
    assert.deepEqual([...mod.extractParsedAliasFlags(src)], ['--batch'])
  })
})

describe('extractDocumentedDispatchFlags', () => {
  it('attributes flags inside a dispatch inline span, cut at shell separators', () => {
    assert.deepEqual(
      doc(
        'Run `node scripts/kovo-dispatch.mjs --dag j.json --bogus && node scripts/x.mjs --other`.',
      ),
      ['1:--dag', '1:--bogus'],
    )
  })

  it('ignores other commands, placeholders, and the bare product name', () => {
    assert.deepEqual(
      doc(
        'Use `dispatch-worker.mjs --mem-tier heavy`, `kovo-dispatch.mjs --<flag>`, `kovo-dispatch` --nope.',
      ),
      [],
    )
    assert.deepEqual(doc('`kovo-dispatch-greening.mjs --gate-log g`'), [])
  })

  it('bare --flag spans attach only within the dispatch clause', () => {
    assert.deepEqual(
      doc('`kovo-dispatch.mjs` with `--hold` or `--phantom`; later `--prove` elsewhere.'),
      ['1:--hold', '1:--phantom'],
    )
    assert.deepEqual(
      doc('`kovo-dispatch.mjs` and `dispatch-worker.mjs --tier x` with `--fallback`'),
      [],
    )
  })

  it('skips negative-example clauses', () => {
    assert.deepEqual(
      doc(
        '`kovo-dispatch.mjs --dag j` (never pass `--fallback-model`; it does not accept `--mem-tier`)',
      ),
      ['1:--dag'],
    )
    assert.deepEqual(doc('`kovo-dispatch.mjs` does not accept `--mem-tier`; removed: `--old`'), [])
  })

  it('reads fenced command lines with continuations and negative comments', () => {
    const text = [
      'intro',
      '```bash',
      'node scripts/kovo-dispatch.mjs --dag jobs.json \\',
      '  --phantom-flag --hold',
      'node scripts/other.mjs --not-dispatch',
      'node scripts/kovo-dispatch.mjs --stream s  # never pass --fallback-model',
      '```',
      '`kovo-dispatch.mjs --dry-run`',
    ].join('\n')
    assert.deepEqual(doc(text), [
      '3:--dag',
      '4:--phantom-flag',
      '4:--hold',
      '6:--stream',
      '8:--dry-run',
    ])
  })
})

function fixtureRepo(docText: string): string {
  const root = mkdtempSync(join(tmpdir(), 'docs-flag-drift-'))
  roots.push(root)
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, '.agents', 'room-skills', 'room'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kovo-dispatch.mjs'),
    [
      'export const USAGE = `Usage:\n  --stream <name>  x\n  --dag <dag.json>  y\n  -h, --help\n`',
      'export function parseDispatchArgs(argv) {',
      "  for (const flag of argv) if (flag === '--batch') return flag",
      '}',
      '',
    ].join('\n'),
  )
  writeFileSync(join(root, '.agents', 'room-skills', 'room', 'SKILL.md'), docText)
  return root
}

const runCli = (args: string[]) =>
  spawnSync(process.execPath, [CHECK, ...args], { encoding: 'utf8', timeout: 4000 })

describe('checkDocsFlagDrift', () => {
  it('passes on the live repo', async () => {
    const r = await mod.checkDocsFlagDrift({ repoDir: REPO_ROOT })
    assert.deepEqual(r.phantoms, [])
    assert.ok(r.ok && r.checked > 0)
  })

  it('CLI: live repo exits 0 with OK', () => {
    const r = runCli([])
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.ok(r.stdout.startsWith('OK docs-flag-drift:'), r.stdout)
  })

  it('CLI: phantom flags exit 1 with exact file:line', () => {
    const repo = fixtureRepo(
      'ok `kovo-dispatch.mjs --stream s --batch b.json`\n\n```\nnode scripts/kovo-dispatch.mjs --dag d --ghost\n```\n',
    )
    const r = runCli(['--repo', repo])
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.ok(
      r.stdout.includes('.agents/room-skills/room/SKILL.md:4: phantom kovo-dispatch flag --ghost'),
      r.stdout,
    )
    assert.ok(r.stdout.includes('FAIL docs-flag-drift: 1 phantom'), r.stdout)
  })

  it('CLI: clean fixture exits 0; unknown arg exits 2', () => {
    const repo = fixtureRepo('`kovo-dispatch.mjs --dag d` and `--help`\n')
    assert.equal(runCli(['--repo', repo]).status, 0)
    assert.equal(runCli(['--bogus']).status, 2)
  })
})
