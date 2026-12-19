/**
 * Rung-1 (<5s, $0, real process): `scripts/check-prose-coaching-ratchet.mts` resolves identity files through the move
 * ledger. A hermetic temp root (no git, so no base-ref compare) pins one open prose dictionary site, then moves the file:
 *   - unrecorded move: the moved site reads as a new identity and the ratchet fails closed;
 *   - ledger-recorded move (`scripts/path-moves.json`): the unchanged site keeps its allowance and the ratchet passes;
 *   - ledger-recorded move of a CHANGED site: still a new identity (the ledger never launders new prose).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT = resolve(
  fileURLToPath(new URL('..', import.meta.url)),
  'scripts',
  'check-prose-coaching-ratchet.mts',
)
const PROVE = 'src/server/verify/coding-prove'
const OLD = `${PROVE}/old-hints.ts`
const MOVED = `${PROVE}/oracles/moved-hints.ts`
const hints = (text: string): string =>
  `export const HINTS: Record<string, string> = {\n  retry: '${text}',\n}\n`
const HINT = 'Send the role:variant request only after the benign control lands on the same route.'

function write(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}

function ratchet(root: string, ...args: string[]) {
  const env = { ...process.env }
  delete env.KOVO_GATE_BASE_REF
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, [SCRIPT, '--root', root, ...args], {
    encoding: 'utf8',
    env,
    timeout: 30_000,
  })
  return { status: r.status, out: r.stdout + r.stderr }
}

/** A temp root whose committed baseline pins the HINTS site at `OLD`, with the file then moved to `MOVED`. */
function movedRoot(t: TestContext, movedText: string): string {
  const root = mkdtempSync(join(tmpdir(), 'prose-ledger-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  write(root, OLD, hints(HINT))
  mkdirSync(join(root, 'scripts'))
  const pinned = ratchet(root, '--write-baseline')
  assert.equal(pinned.status, 0, pinned.out)
  rmSync(join(root, OLD))
  write(root, MOVED, hints(movedText))
  return root
}

const ledger = (root: string): void =>
  write(
    root,
    'scripts/path-moves.json',
    JSON.stringify({
      version: 1,
      moves: [{ from: OLD, to: MOVED, wave: 'W5', shimExpiresWave: 'W5', kind: 'split' }],
    }),
  )

describe('prose-coaching ratchet: ledger-recorded moves keep their allowance', () => {
  it('an unrecorded move of a pinned site fails closed as a new identity', t => {
    const root = movedRoot(t, HINT)
    const r = ratchet(root)
    assert.equal(r.status, 1, r.out)
    assert.ok(r.out.includes(`open-prose-dictionary ${MOVED}#HINTS/retry@`), r.out)
  })

  it('a ledger-recorded move of the unchanged site passes', t => {
    const root = movedRoot(t, HINT)
    ledger(root)
    const r = ratchet(root)
    assert.equal(r.status, 0, r.out)
    assert.ok(r.out.includes('PASS prose-coaching ratchet'), r.out)
  })

  it('a ledger-recorded move never admits a changed site', t => {
    const root = movedRoot(t, `${HINT} Then retry once.`)
    ledger(root)
    const r = ratchet(root)
    assert.equal(r.status, 1, r.out)
    assert.ok(r.out.includes(`open-prose-dictionary ${MOVED}#HINTS/retry@`), r.out)
  })
})
