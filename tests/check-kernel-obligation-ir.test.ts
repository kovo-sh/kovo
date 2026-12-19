/**
 * C78-PROOF-IR Wave 2a (`w2a-guard`): the proof-obligation IR AST guard (`scripts/check-kernel-obligation-ir.ts`).
 * Pins each of the six bypass rules against its clean twin, the proof-token vocabulary read from the primitives AST,
 * and the real script process on the live repo plus git fixture roots (guarded-by-default new files, stale entries,
 * shrink-only membership vs `--base`, live-shim split inheritance, fail-closed inputs).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  PENDING_FILE,
  TOKEN_FILE,
  findObligationSites,
  parsePendingList,
  readProofTokens,
  type ObligationRule,
} from '../scripts/check-kernel-obligation-ir.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GUARD = join(REPO, 'scripts', 'check-kernel-obligation-ir.ts')
const TOKENS = readProofTokens(REPO)
const rules = (src: string): ObligationRule[] =>
  findObligationSites('k.ts', src, TOKENS).map(s => s.rule)
const {
  KOVO_GATE_BASE_REF: _base,
  GIT_DIR: _gd,
  GIT_WORK_TREE: _gw,
  GIT_INDEX_FILE: _gi,
  ...ENV
} = process.env

describe('proof-token vocabulary is read from the primitives AST, never duplicated', () => {
  it('holds the brand, the four tokens and the derived ReadbackPair', () => {
    for (const t of ['ObligationProof', 'Before', 'Same', 'Whole', 'Quiet', 'ReadbackPair']) {
      assert.ok(TOKENS.has(t), t)
    }
    assert.equal(TOKENS.has('ObligationLeaf'), false)
    assert.equal(TOKENS.has('ObligationView'), false)
  })
})

describe('rule 1: brandCast', () => {
  it('flags as / angle-bracket / double casts and renamed imports', () => {
    assert.deepEqual(rules(`const p = x as Before<'a', 'b'>`), ['brandCast'])
    assert.deepEqual(rules(`const p = x as unknown as ReadbackPair<'a', 'b', 'c'>`), ['brandCast'])
    assert.deepEqual(rules(`const p = <Whole<'a'>>x`), ['brandCast'])
    assert.deepEqual(rules(`const p = x as readonly [Same<'a', 'b', 'origin'>]`), ['brandCast'])
    assert.deepEqual(
      rules(`import type { Quiet as Q } from './p.ts'\nconst p = x as Q<'a', 'b', 'g'>`),
      ['brandCast'],
    )
    assert.deepEqual(rules(`const p = x as P.ObligationProof<{ readonly whole: 'a' }>`), [
      'brandCast',
    ])
  })
  it('ignores casts to non-token types and as const', () => {
    assert.deepEqual(rules(`const p = x as ObligationLeaf; const q = ['a'] as const`), [])
    assert.deepEqual(
      rules(`const s = need({ kind: 'before', a: 'x', b: 'y' }, 'code') satisfies NeedNode<L, C>`),
      [],
    )
  })
})

describe('rule 2: viewBypass', () => {
  it('flags direct order / placeIn / bind readings, element calls and destructures', () => {
    assert.deepEqual(rules(`if (view.order(a, b) === 'before') f()`), ['viewBypass'])
    assert.deepEqual(rules(`const p = c.view?.placeIn(x, { open: a, close: b })`), ['viewBypass'])
    assert.deepEqual(rules(`const b = v.bind(rp, rd, ['origin'], { baseline: null })`), [
      'viewBypass',
    ])
    assert.deepEqual(rules(`const o = view['order'](a, b)`), ['viewBypass'])
    assert.deepEqual(rules(`const { order, ref } = view`), ['viewBypass'])
  })
  it('ignores the evaluator and unrelated readings', () => {
    assert.deepEqual(
      rules(`const r = evaluateObligationTree(spec, view, { arms, groups: {} })`),
      [],
    )
    assert.deepEqual(
      rules(`const e = view.envelope(x); const t = view.ref('id'); const o = orderOf(a)`),
      [],
    )
  })
})

describe('rule 3: rawOrdering', () => {
  it('flags steps position reads and raw seq / timestampMs / index comparisons', () => {
    assert.deepEqual(rules(`const i = steps.indexOf(a)`), ['rawOrdering'])
    assert.deepEqual(rules(`const i = ctx.steps.findIndex(s => s.id === id)`), ['rawOrdering'])
    assert.deepEqual(rules(`if (a.seq < b.seq) f()`), ['rawOrdering'])
    assert.deepEqual(rules(`if (a.timestampMs >= b.timestampMs) f()`), ['rawOrdering'])
    assert.deepEqual(rules(`if (xs.indexOf(a) < xs.indexOf(b)) f()`), ['rawOrdering'])
  })
  it('ignores non-ordering seq reads and position reads of other arrays', () => {
    assert.deepEqual(
      rules(`const s = a.seq; const ok = a.seq === b.seq; const i = names.indexOf('x')`),
      [],
    )
  })
})

describe('rule 4: crossArmIdentity', () => {
  it('flags actorPersona and requestHeaders[...] string (in)equality, normalized or not', () => {
    assert.deepEqual(rules(`if (a.actorPersona === b.actorPersona) f()`), ['crossArmIdentity'])
    assert.deepEqual(rules(`if (e.actorPersona !== 'admin') f()`), ['crossArmIdentity'])
    assert.deepEqual(rules(`if (p.requestHeaders[k] == c.requestHeaders[k]) f()`), [
      'crossArmIdentity',
    ])
    assert.deepEqual(rules(`if (p.requestHeaders['x-k']?.toLowerCase().trim() === v) f()`), [
      'crossArmIdentity',
    ])
  })
  it('ignores principal ids and header membership', () => {
    assert.deepEqual(
      rules(`if (a.principalId === b.principalId) f(); const h = k in p.requestHeaders`),
      [],
    )
  })
})

describe('rule 5: silentBodyFold', () => {
  it('flags responseText(...) ?? / || string folds, through normalizing calls', () => {
    assert.deepEqual(rules(`const t = responseText(f) ?? ''`), ['silentBodyFold'])
    assert.deepEqual(rules(`const t = view.responseText(f)?.trim() ?? ''`), ['silentBodyFold'])
    assert.deepEqual(rules(`const t = responseText(f) || \`\``), ['silentBodyFold'])
  })
  it('ignores null folds and non-literal fallbacks', () => {
    assert.deepEqual(rules(`const t = responseText(f) ?? null; const u = responseText(f) ?? c`), [])
  })
})

describe('rule 6: localSealWrapper', () => {
  it('flags local seal* functions, arrows, methods and object members', () => {
    assert.deepEqual(rules(`function sealFacts(fs) { return sealEvidence(fs) }`), [
      'localSealWrapper',
    ])
    assert.deepEqual(rules(`const sealRound = (fs) => sealEvidence(fs)`), ['localSealWrapper'])
    assert.deepEqual(rules(`class K { seal() { return null } }`), ['localSealWrapper'])
    assert.deepEqual(rules(`const o = { sealArms: function () { return null } }`), [
      'localSealWrapper',
    ])
  })
  it('ignores sealed* readers, non-function bindings and calls to the one seal', () => {
    assert.deepEqual(
      rules(`function sealedResponseText(f) { return null }; const sealCount = 1`),
      [],
    )
    assert.deepEqual(rules(`const v = sealEvidence(facts)`), [])
  })
})

describe('parsePendingList fails closed', () => {
  it('rejects non-arrays, non-strings and unsorted / duplicate entries', () => {
    assert.throws(() => parsePendingList('{', 'x'), /invalid JSON/)
    assert.throws(() => parsePendingList('{"pending": {}}', 'x'), /array/)
    assert.throws(() => parsePendingList('{"pending": [1]}', 'x'), /array/)
    assert.throws(() => parsePendingList('{"pending": ["b", "a"]}', 'x'), /sorted and unique/)
    assert.throws(() => parsePendingList('{"pending": ["a", "a"]}', 'x'), /sorted and unique/)
    assert.deepEqual(parsePendingList('{"pending": ["a", "b"]}', 'x'), ['a', 'b'])
  })
})

// ---------------------------------------------------------------------------------------------
// Real process: the live repo and git fixture roots
// ---------------------------------------------------------------------------------------------

const ORACLES = 'src/server/kernel/oracles'
const CLEAN = `export const ok = (r: { ok: boolean }) => r.ok\n`
const DIRTY = `export const early = (a: { seq: number }, b: { seq: number }) => a.seq < b.seq\n`

function cli(root: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [GUARD, '--root', root, ...args], {
    cwd: root,
    env: ENV,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.ifError(r.error)
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

function git(root: string, ...args: string[]): void {
  const r = spawnSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args],
    {
      cwd: root,
      env: ENV,
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 0, r.stderr)
}

function write(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

const pendingJson = (files: readonly string[]) =>
  `${JSON.stringify({ pending: [...files].sort() }, null, 2)}\n`

/** A committed fixture root (`base` tag) with the real token file, one dirty pending oracle and one clean one. */
function fixture(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-obligation-ir-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, dirname(TOKEN_FILE)), { recursive: true })
  copyFileSync(join(REPO, TOKEN_FILE), join(root, TOKEN_FILE))
  write(root, {
    [`${ORACLES}/legacy.ts`]: DIRTY,
    [`${ORACLES}/migrated.ts`]: CLEAN,
    'src/server/kernel/invariants/inv.ts': CLEAN,
    [PENDING_FILE]: pendingJson([`${ORACLES}/legacy.ts`]),
  })
  git(root, 'init', '-q')
  git(root, 'add', '-A')
  git(root, 'commit', '-qm', 'base')
  git(root, 'tag', 'base')
  return root
}

describe('check-kernel-obligation-ir (real process)', () => {
  it('passes on the live repo against main', () => {
    const r = spawnSync(process.execPath, [GUARD, '--base', 'main'], {
      cwd: REPO,
      env: ENV,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`)
    assert.ok(r.stdout.includes('check-kernel-obligation-ir PASS'), r.stdout)
  })

  it('passes a fixture whose only sites live in pending files', t => {
    const root = fixture(t)
    const r = cli(root, '--base', 'base')
    assert.equal(r.status, 0, r.out)
    assert.ok(r.out.includes('2/3 kernel oracle / invariant files guarded, 1 pending'), r.out)
  })

  it('guards a new kernel file by default and names the rule + site', t => {
    const root = fixture(t)
    write(root, { [`${ORACLES}/fresh.ts`]: `export const t = (f: F) => responseText(f) ?? ''\n` })
    const r = cli(root)
    assert.equal(r.status, 1, r.out)
    assert.ok(r.out.includes('silentBodyFold: 1 site(s)'), r.out)
    assert.ok(r.out.includes(`${ORACLES}/fresh.ts:1`), r.out)
  })

  it('fails a regression in a migrated (non-pending) file', t => {
    const root = fixture(t)
    write(root, { [`${ORACLES}/migrated.ts`]: DIRTY })
    const r = cli(root, '--base', 'base')
    assert.equal(r.status, 1, r.out)
    assert.ok(r.out.includes('rawOrdering'), r.out)
  })

  it('shrink-only: adding a file to pending fails vs --base, removing a migrated one passes', t => {
    const root = fixture(t)
    write(root, {
      [`${ORACLES}/fresh.ts`]: DIRTY,
      [PENDING_FILE]: pendingJson([`${ORACLES}/legacy.ts`, `${ORACLES}/fresh.ts`]),
    })
    let r = cli(root, '--base', 'base')
    assert.equal(r.status, 1, r.out)
    assert.ok(
      r.out.includes(`${ORACLES}/fresh.ts: added to ${PENDING_FILE} (shrink-only vs base)`),
      r.out,
    )
    assert.equal(cli(root).status, 0, 'without --base membership is judged on HEAD only')

    write(root, {
      [`${ORACLES}/fresh.ts`]: CLEAN,
      [`${ORACLES}/legacy.ts`]: CLEAN,
      [PENDING_FILE]: pendingJson([]),
    })
    r = cli(root, '--base', 'base')
    assert.equal(r.status, 0, r.out)
  })

  it('fails a stale pending entry (migrated or deleted file) until it is removed', t => {
    const root = fixture(t)
    write(root, { [`${ORACLES}/legacy.ts`]: CLEAN })
    let r = cli(root, '--base', 'base')
    assert.equal(r.status, 1, r.out)
    assert.ok(r.out.includes('migrated (0 sites) but still pending'), r.out)
    rmSync(join(root, ORACLES, 'legacy.ts'))
    r = cli(root, '--base', 'base')
    assert.equal(r.status, 1, r.out)
    assert.ok(r.out.includes('names no scanned kernel oracle / invariant file'), r.out)
  })

  it('--write-pending prunes migrated and deleted entries only, keeping a still-pending one', t => {
    const root = fixture(t)
    const gone = `${ORACLES}/gone.ts`
    const still = `${ORACLES}/still.ts`
    write(root, {
      [still]: DIRTY,
      [PENDING_FILE]: `${JSON.stringify(
        { description: 'kept', pending: [gone, `${ORACLES}/legacy.ts`, still].sort() },
        null,
        2,
      )}\n`,
    })
    git(root, 'add', '-A')
    git(root, 'commit', '-qm', 'more pending')
    git(root, 'tag', 'base2')
    write(root, { [`${ORACLES}/legacy.ts`]: CLEAN })
    const r = cli(root, '--write-pending', '--base', 'base2')
    assert.equal(r.status, 0, r.out)
    assert.ok(r.out.includes('pruned 2 stale entries'), r.out)
    const doc = JSON.parse(readFileSync(join(root, PENDING_FILE), 'utf8'))
    assert.deepEqual(doc, { description: 'kept', pending: [still] })
    const again = cli(root, '--write-pending')
    assert.equal(again.status, 0, again.out)
    assert.ok(!again.out.includes('pruned'), 'nothing stale: the list is left as is')
  })

  it('--write-pending never adds an entry and still fails every other violation', t => {
    const root = fixture(t)
    const fresh = `${ORACLES}/fresh.ts`
    write(root, {
      [fresh]: DIRTY,
      [`${ORACLES}/migrated.ts`]: DIRTY,
      [PENDING_FILE]: pendingJson([`${ORACLES}/legacy.ts`, fresh]),
    })
    const r = cli(root, '--write-pending', '--base', 'base')
    assert.equal(r.status, 1, r.out)
    assert.ok(!r.out.includes('pruned'), r.out)
    assert.ok(r.out.includes(`${fresh}: added to ${PENDING_FILE} (shrink-only vs base)`), r.out)
    assert.ok(r.out.includes(`${ORACLES}/migrated.ts:1`), 'a guarded-file site is never waived')
    assert.equal(
      readFileSync(join(root, PENDING_FILE), 'utf8'),
      pendingJson([`${ORACLES}/legacy.ts`, fresh]),
      'the dirty, newly added entry stays (and fails); nothing was added to cover migrated.ts',
    )
    write(root, { [`${ORACLES}/legacy.ts`]: CLEAN })
    const pruned = cli(root, '--write-pending', '--base', 'base')
    assert.equal(pruned.status, 1, 'the prune re-runs the full check: the rest still fails')
    assert.deepEqual(JSON.parse(readFileSync(join(root, PENDING_FILE), 'utf8')).pending, [fresh])
  })

  it('a validated live-shim split of a pending file keeps its debt on the targets', t => {
    const root = fixture(t)
    const parts = [`${ORACLES}/legacy-1.ts`, `${ORACLES}/legacy-2.ts`]
    const ledger = (live: boolean) =>
      JSON.stringify({
        version: 1,
        moves: parts.map(to => ({
          from: `${ORACLES}/legacy.ts`,
          to,
          wave: 'W5',
          shimExpiresWave: 'W9',
          kind: 'split',
          ...(live ? { liveShimUntil: 'c78-w9z' } : {}),
        })),
      })
    write(root, {
      [`${ORACLES}/legacy.ts`]: `export * from './legacy-1.ts'\nexport * from './legacy-2.ts'\n`,
      [parts[0]!]: DIRTY,
      [parts[1]!]: DIRTY.replace('early', 'late'),
      [PENDING_FILE]: pendingJson(parts),
      'scripts/path-moves.json': ledger(true),
    })
    let r = cli(root, '--base', 'base')
    assert.equal(r.status, 0, r.out)
    write(root, { 'scripts/path-moves.json': ledger(false) })
    r = cli(root, '--base', 'base')
    assert.equal(r.status, 1, 'a retired split inherits nothing (fail closed)')
    assert.ok(r.out.includes(`${parts[0]}: added to ${PENDING_FILE}`), r.out)
  })

  it('bootstraps when the base predates the list, and fails closed on bad inputs', t => {
    const root = fixture(t)
    git(root, 'rm', '-q', PENDING_FILE)
    git(root, 'commit', '-qm', 'drop list')
    git(root, 'tag', 'nolist')
    write(root, { [PENDING_FILE]: pendingJson([`${ORACLES}/legacy.ts`]) })
    let r = cli(root, '--base', 'nolist')
    assert.equal(r.status, 0, r.out)
    assert.ok(r.out.includes('(base none)'), r.out)

    r = cli(root, '--base', 'no-such-ref')
    assert.equal(r.status, 2, r.out)
    assert.ok(r.out.includes('--base: cannot resolve no-such-ref'), r.out)

    write(root, { [PENDING_FILE]: '{"pending": "all"}' })
    assert.equal(cli(root).status, 2)
    rmSync(join(root, PENDING_FILE))
    assert.equal(cli(root).status, 2)

    write(root, {
      [PENDING_FILE]: pendingJson([`${ORACLES}/legacy.ts`]),
      [TOKEN_FILE]: 'export type X = 1\n',
    })
    r = cli(root)
    assert.equal(r.status, 2, r.out)
    assert.ok(r.out.includes('no exported alias reaches ObligationProof'), r.out)
    assert.equal(cli(root, '--bogus').status, 2)
  })
})
