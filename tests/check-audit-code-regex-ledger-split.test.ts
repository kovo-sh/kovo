/**
 * `check-audit-code-regex.ts` base-relative ratchet: a file split recorded in the move ledger conserves its regex
 * allowance across the ledger-linked files (same rule as the semantic-regex and arbitrary-caps ratchets), while an
 * unrecorded split or a raised total still fails. Real process against a throwaway git fixture repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'check-audit-code-regex.ts')
const AUDIT = 'src/server/discovery/audit'
const BASELINE = 'scripts/audit-code-regex-baseline.json'

function git(root: string, ...args: string[]): string {
  const res = spawnSync('git', args, { cwd: root, encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr)
  return res.stdout.trim()
}

function write(root: string, files: Readonly<Record<string, string>>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

const baseline = (files: Readonly<Record<string, number>>): string =>
  `${JSON.stringify({ version: 1, files }, null, 2)}\n`
const ledger = (to: string): string =>
  `${JSON.stringify({ version: 1, moves: [{ from: `${AUDIT}/a.ts`, to, wave: 'W5', shimExpiresWave: 'W5', kind: 'split' }] })}\n`

/** Base commit: `a.ts` holds two regexes; the branch splits one into `b.ts` with the given extra files. */
function withSplit(
  branch: Readonly<Record<string, string>>,
  body: (root: string, base: string) => void,
): void {
  const root = mkdtempSync(join(tmpdir(), 'acr-ledger-'))
  try {
    git(root, 'init', '-q')
    write(root, {
      [`${AUDIT}/a.ts`]: 'export const A = /a/\nexport const B = /b/\n',
      [BASELINE]: baseline({ [`${AUDIT}/a.ts`]: 2 }),
    })
    git(root, 'add', '-A')
    git(root, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'base')
    const base = git(root, 'rev-parse', 'HEAD')
    write(root, {
      [`${AUDIT}/a.ts`]: 'export const A = /a/\n',
      [`${AUDIT}/b.ts`]: 'export const B = /b/\n',
      ...branch,
    })
    body(root, base)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

function runGate(root: string, base: string): { status: number | null; output: string } {
  const res = spawnSync(process.execPath, [SCRIPT, '--root', root], {
    encoding: 'utf8',
    env: { ...process.env, KOVO_GATE_BASE_REF: base },
  })
  return { status: res.status, output: `${res.stdout}${res.stderr}` }
}

test('a ledger-recorded split keeps the moved regex allowance', () => {
  withSplit(
    {
      [BASELINE]: baseline({ [`${AUDIT}/a.ts`]: 1, [`${AUDIT}/b.ts`]: 1 }),
      'scripts/path-moves.json': ledger(`${AUDIT}/b.ts`),
    },
    (root, base) => {
      const { status, output } = runGate(root, base)
      assert.equal(status, 0, output)
      assert.match(output, /check-audit-code-regex: PASS/)
    },
  )
})

test('an unrecorded split still reads as a raised allowance', () => {
  withSplit(
    { [BASELINE]: baseline({ [`${AUDIT}/a.ts`]: 1, [`${AUDIT}/b.ts`]: 1 }) },
    (root, base) => {
      const { status, output } = runGate(root, base)
      assert.equal(status, 1, output)
      assert.match(output, /baseline raised above .*b\.ts 0 -> 1/)
    },
  )
})

test('a ledger-recorded split never raises the conserved total', () => {
  withSplit(
    {
      [`${AUDIT}/b.ts`]: 'export const B = /b/\nexport const C = /c/\n',
      [BASELINE]: baseline({ [`${AUDIT}/a.ts`]: 1, [`${AUDIT}/b.ts`]: 2 }),
      'scripts/path-moves.json': ledger(`${AUDIT}/b.ts`),
    },
    (root, base) => {
      const { status, output } = runGate(root, base)
      assert.equal(status, 1, output)
      assert.match(output, /baseline raised above .*a\.ts \+ .*b\.ts 2 -> 3/)
    },
  )
})
