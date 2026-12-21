/**
 * `ratchet-never-fires` class flush (QA P1): three static gates silently passed violating branches through
 * matching / diff / baseline gaps. Real-process, hermetic temp repos, each scenario with a violating (fails
 * closed) and a clean (passes) arm:
 *
 *  1. scripts/check-contract-change.ts — authorizing trailers were regex-matched over the whole message (`%B`),
 *     so a trailer-shaped SUBJECT or a prose mention authorized a kernel edit; any touched corpus file counted
 *     as parity coverage, even a malformed one or a whitespace-only rewrite of an existing case.
 *  2. scripts/check-unwired.ts — the base-relative comparator never compared `keepUnwired`, so a branch could
 *     self-park a new unwired export as `keep-unwired` in the same diff.
 *  3. scripts/lib/unwired-ticket-gate.mts — a `ticketedAdditions` row already on base read as "not new", so a
 *     branch could extend its `expires` (or swap its `ticket`) forever without an `Allow-unwired-ticket` trailer.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { raisedUnwiredBaseline, type UnwiredBaseline } from '../scripts/check-unwired.ts'
import { EMPTY_MOVE_LEDGER } from '../scripts/lib/path-aliases.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CONTRACT = join(ROOT, 'scripts/check-contract-change.ts')
const UNWIRED = join(ROOT, 'scripts/check-unwired.ts')
const KERNEL = 'src/server/kernel/a.ts'
const CASE = 'tests/parity/corpus/known-case-fp.json'
const BASELINE = 'scripts/unwired-baseline.json'

function tempRepo(t: TestContext, files: Record<string, string>) {
  const sandbox = mkdtempSync(join(tmpdir(), 'ratchet-class-'))
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  const env = hermeticHostEnv(join(sandbox, 'host'), {
    KOVO_GATE_BASE_REF: 'main',
    KOVO_POOL_OFF: '1',
  })
  const dir = join(sandbox, 'repo')
  mkdirSync(dir)
  const git = (...args: string[]) => {
    const r = spawnSync(
      'git',
      ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args],
      {
        cwd: dir,
        env,
        encoding: 'utf8',
      },
    )
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  const commit = (message: string) => {
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', message)
  }
  git('init', '-q', '-b', 'main')
  for (const [rel, text] of Object.entries(files)) write(rel, text)
  commit('base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-qb', 'agents/feat')
  return { dir, env, base, git, write, commit }
}

type Repo = ReturnType<typeof tempRepo>
const run = (r: Repo, script: string, ...args: string[]) => {
  const p = spawnSync(process.execPath, [script, '--root', r.dir, ...args], {
    cwd: r.dir,
    env: r.env,
    encoding: 'utf8',
  })
  return { code: p.status, out: `${p.stdout}\n${p.stderr}` }
}

// ---------------------------------------------------------------------------------------------------------------
// 1. check-contract-change
// ---------------------------------------------------------------------------------------------------------------

const caseJson = (expected: unknown, indent?: number) =>
  `${JSON.stringify({ id: 'known-case-fp', expected }, null, indent)}\n`

function kernelRepo(t: TestContext): Repo {
  const r = tempRepo(t, {
    'scripts/kernel-manifest.json': `${JSON.stringify({ version: 1, files: [KERNEL] })}\n`,
    [KERNEL]: 'export const a = 1\n',
    [CASE]: caseJson({ confirmed: true }),
  })
  r.write(KERNEL, 'export const a = 2\n')
  return r
}
const contract = (r: Repo) => run(r, CONTRACT, '--base', r.base)

test('contract-change: a trailer-shaped subject or a prose mention never authorizes a kernel edit', t => {
  for (const message of [
    'Kernel-cosmetic: tidy oracle names',
    'fix(kernel): widen guard\n\nThis change is not a\nContract-change: C-1 claim, see the review thread.',
  ]) {
    const r = kernelRepo(t)
    r.commit(message)
    const res = contract(r)
    assert.equal(res.code, 1, `${JSON.stringify(message)} must fail closed: ${res.out}`)
    assert.match(res.out, /FAIL \(1 confirmation-kernel file\(s\) changed/)
  }
})

test('contract-change: a body trailer paragraph still authorizes (clean arm)', t => {
  const r = kernelRepo(t)
  r.commit(
    'fix(kernel): widen guard\n\nContract-change: C-1 intentional verdict change\nCo-Authored-By: x <x@x>',
  )
  const res = contract(r)
  assert.equal(res.code, 0, res.out)
  assert.match(res.out, /covered by Contract-change: C-1 intentional verdict change/)
})

test('contract-change: a malformed or format-only corpus touch is not parity coverage', t => {
  const malformed = kernelRepo(t)
  malformed.write('tests/parity/corpus/junk.json', 'not json\n')
  malformed.commit('fix(kernel): widen guard')
  assert.equal(contract(malformed).code, 1, 'a non-case corpus file covers nothing')

  const reformatted = kernelRepo(t)
  reformatted.write(CASE, caseJson({ confirmed: true }, 2))
  reformatted.commit('fix(kernel): widen guard')
  assert.equal(
    contract(reformatted).code,
    1,
    'a whitespace-only rewrite of an existing case covers nothing',
  )
})

test('contract-change: an added case or a semantic case edit still covers the range (clean arm)', t => {
  const added = kernelRepo(t)
  added.write('tests/parity/corpus/new-case-tp.json', `${JSON.stringify({ id: 'new-case-tp' })}\n`)
  added.commit('fix(kernel): widen guard')
  const addedRes = contract(added)
  assert.equal(addedRes.code, 0, addedRes.out)

  const edited = kernelRepo(t)
  edited.write(CASE, caseJson({ confirmed: false }))
  edited.commit('fix(kernel): widen guard')
  const res = contract(edited)
  assert.equal(res.code, 0, res.out)
  assert.match(res.out, /covered by 1 parity corpus case/)
})

// ---------------------------------------------------------------------------------------------------------------
// 2 + 3. check-unwired base-relative ratchet (keepUnwired) and unwired-ticket-gate (widened rows)
// ---------------------------------------------------------------------------------------------------------------

const KEEP = {
  key: 'src/a.ts::kept',
  disposition: 'keep-unwired',
  ticket: 'T-KEEP',
  reason: 'measured gate',
}
const PARK = {
  key: 'src/b.ts::parked',
  disposition: 'keep-unwired',
  ticket: 'T-PARK',
  reason: 'self-parked',
}
const ROW = { key: 'src/c.ts::ticketed', owner: 'w', ticket: 'T-ROW', expires: '2099-01-01' }
type Keep = typeof KEEP
type Row = typeof ROW

const baseline = (keep: readonly Keep[], rows: readonly Row[]) =>
  `${JSON.stringify(
    {
      version: 1,
      allowedCycles: [],
      keepUnwired: keep,
      baselinedExports: rows.map(r => r.key),
      ticketedAdditions: rows,
    },
    null,
    2,
  )}\n`

function unwiredRepo(
  t: TestContext,
  keep: readonly Keep[],
  rows: readonly Row[],
  message: string,
): Repo {
  const r = tempRepo(t, { [BASELINE]: baseline([KEEP], [ROW]) })
  r.write(BASELINE, baseline(keep, rows))
  r.commit(message)
  return r
}

test('check-unwired (real process): a self-parked keepUnwired row fails closed; its trailer admits it', t => {
  const res = run(
    unwiredRepo(t, [KEEP, PARK], [ROW], 'feat: park an export as keep-unwired'),
    UNWIRED,
  )
  assert.equal(res.code, 1, res.out)
  assert.match(
    res.out,
    /keepUnwired \+ src\/b\.ts::parked \(ticket T-PARK: no 'Allow-unwired-ticket: T-PARK'/,
  )
  const ok = run(
    unwiredRepo(t, [KEEP, PARK], [ROW], 'feat: park\n\nAllow-unwired-ticket: T-PARK'),
    UNWIRED,
  )
  assert.equal(ok.code, 0, ok.out)
})

test('unwired-ticket-gate (real process): a widened base row fails closed; an authorized renewal passes', t => {
  const renewed = { ...ROW, expires: '2199-01-01' }
  const later = run(unwiredRepo(t, [KEEP], [renewed], 'chore: renew'), UNWIRED)
  assert.equal(later.code, 1, later.out)
  assert.match(
    later.out,
    /ticketedAdditions \+ src\/c\.ts::ticketed \(widened expires 2099-01-01 -> 2199-01-01; ticket T-ROW/,
  )
  const ok = run(
    unwiredRepo(t, [KEEP], [renewed], 'chore: renew\n\nAllow-unwired-ticket: T-ROW'),
    UNWIRED,
  )
  assert.equal(ok.code, 0, ok.out)
})

/** The comparator matrix in-process (the CLI arms above prove the same comparator gates `main()`). */
const compare = (keep: readonly Keep[], rows: readonly Row[], trailers: readonly string[] = []) =>
  raisedUnwiredBaseline(
    JSON.parse(baseline([KEEP], [ROW])) as UnwiredBaseline,
    JSON.parse(baseline(keep, rows)) as UnwiredBaseline,
    { kind: 'trailers', allowed: () => new Set(trailers) },
    EMPTY_MOVE_LEDGER,
  )

test('comparator: violating keepUnwired / ticketedAdditions shapes fail closed', () => {
  assert.equal(
    compare([KEEP, PARK], [ROW], ['T-OTHER']).length,
    1,
    'a trailer naming another ticket authorizes nothing',
  )
  assert.match(
    compare([KEEP], [{ ...ROW, ticket: 'T-SWAP' }]).join('\n'),
    /widened ticket T-ROW -> T-SWAP/,
  )
  assert.match(
    compare([KEEP], [{ ...ROW, expires: '2199-01-01' }], ['T-OTHER']).join('\n'),
    /widened expires/,
  )
})

test('comparator: base rows, prunes, and narrowed rows pass (clean arm)', () => {
  for (const [keep, rows] of [
    [[KEEP], [ROW]],
    [[], [ROW]],
    [[KEEP], []],
    [[KEEP], [{ ...ROW, expires: '2098-01-01' }]],
  ] as const) {
    assert.deepEqual(compare(keep, rows), [])
  }
})
