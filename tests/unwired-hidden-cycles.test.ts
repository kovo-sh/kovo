/**
 * An import cycle that is on the base is not new only because the scan limit hid it there (real process over a small git
 * repository). The base holds more cycles than `check-unwired` counts, so its list lacks `old/a <-> old/b`. The branch
 * deletes the other cycles and the old one comes into view: it may be listed when the base tree has every import of it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const CHECK = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts/check-unwired.ts',
)
const BASELINE = 'scripts/unwired-baseline.json'
const A = 'src/old/a.ts'
const B = 'src/old/b.ts'
const C = 'src/old/c.ts'
const OLD = `${A} -> ${B} -> ${A}`

const sandbox = mkdtempSync(join(tmpdir(), 'unwired-hidden-'))
after(() => rmSync(sandbox, { recursive: true, force: true }))
const trace = join(sandbox, 'git-trace')
const env = hermeticHostEnv(join(sandbox, 'host'), {
  KOVO_GATE_BASE_REF: 'main',
  KOVO_POOL_OFF: '1',
})
const dir = join(sandbox, 'repo')
mkdirSync(dir)

const git = (...args: string[]) => {
  const r = spawnSync('git', args, { cwd: dir, env, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}
const write = (rel: string, text: string) => {
  mkdirSync(dirname(join(dir, rel)), { recursive: true })
  writeFileSync(join(dir, rel), text)
}
const list = (allowedCycles: readonly string[]) =>
  write(
    BASELINE,
    JSON.stringify({ version: 1, allowedCycles, keepUnwired: [], baselinedExports: [] }),
  )
const importing = (...specs: string[]) => `${specs.map(s => `import '${s}'\n`).join('')}export {}\n`
/** One drop-in of the move ledger. */
const moved = (...moves: (readonly [string, string])[]) => {
  const rest = { wave: 'W5', shimExpiresWave: 'W5', kind: 'move' }
  write('scripts/path-moves.json', JSON.stringify({ version: 1, moves: [] }))
  write(
    'scripts/path-moves.d/case.json',
    JSON.stringify({ version: 1, moves: moves.map(([from, to]) => ({ from, to, ...rest })) }),
  )
}

const check = (...args: string[]) => {
  rmSync(trace, { force: true })
  const r = spawnSync(process.execPath, [CHECK, '--root', dir, ...args], {
    cwd: dir,
    env: { ...env, GIT_TRACE: trace },
    encoding: 'utf8',
  })
  const readBaseTree = existsSync(trace) && /checkout/.test(readFileSync(trace, 'utf8'))
  return { code: r.status, stdout: r.stdout, out: `${r.stdout}\n${r.stderr}`, readBaseTree }
}

/** A fresh branch off main that deletes the other cycles, changed by `edit`, then checked. */
const branch = (cycles: readonly string[], edit: () => void = () => {}) => {
  git('checkout', '-qf', '-B', 'feat', 'main')
  git('clean', '-qfd')
  git('rm', '-rq', 'src/many')
  list(cycles)
  edit()
  git('add', '-A')
  git('commit', '-qm', 'feat')
  const res = check()
  assert.equal(
    spawnSync('git', ['status', '--porcelain'], { cwd: dir, env, encoding: 'utf8' }).stdout,
    '',
    'the check leaves the checkout and its index alone',
  )
  return res
}

// Six files that all import each other close 409 cycles, and `src/many` sorts before `src/old`.
git('init', '-q', '-b', 'main')
const many = [0, 1, 2, 3, 4, 5]
for (const n of many)
  write(`src/many/m${n}.ts`, importing(...many.filter(m => m !== n).map(m => `./m${m}.ts`)))
write(A, importing('./b.ts', './c.ts'))
write(B, importing('./a.ts'))
write(C, importing())
write('src/old/p.ts', importing('./a.ts'))
list([])
git('add', '-A')
git('commit', '-qm', 'tree')
const scan = JSON.parse(check('--json').stdout) as { cycles: string[] }
list(scan.cycles)
git('add', '-A')
git('commit', '-qm', 'list')

test('a listed cycle the base tree holds is allowed; the base scan never showed it', () => {
  assert.ok(scan.cycles.length > 200, `${scan.cycles.length} cycles`)
  assert.ok(!scan.cycles.includes(OLD), 'the limit hides the old cycle on the base')
  const res = branch([OLD])
  assert.equal(res.code, 0, res.out)
  assert.ok(res.readBaseTree)
})

test('without a listed addition the cycle is refused and the base tree is not read', () => {
  const res = branch([])
  assert.equal(res.code, 1, res.out)
  assert.match(res.out, /FAIL \[new-cycle\]: src\/old\/a\.ts -> src\/old\/b\.ts/)
  assert.ok(!res.readBaseTree)
})

test('a cycle with one import the base lacks is refused, listed beside an old one or not listed', () => {
  const fresh = `${A} -> ${C} -> ${A}`
  const edit = () => write(C, importing('./a.ts'))
  const listed = branch([OLD, fresh], edit)
  assert.equal(listed.code, 1, listed.out)
  assert.match(listed.out, /allowedCycles \+ src\/old\/a\.ts -> src\/old\/c\.ts -> src\/old\/a\.ts/)
  assert.doesNotMatch(listed.out, /allowedCycles \+ src\/old\/a\.ts -> src\/old\/b\.ts/)
  const unlisted = branch([OLD], edit)
  assert.equal(unlisted.code, 1, unlisted.out)
  assert.match(unlisted.out, /FAIL \[new-cycle\]: src\/old\/a\.ts -> src\/old\/c\.ts/)
})

const Z = 'src/old/z.ts'

test('a moved file keeps its old imports, with or without a shim at its old path', () => {
  const cycle = `${B} -> ${Z} -> ${B}`
  const bare = branch([cycle], () => {
    git('mv', A, Z)
    write(B, importing('./z.ts'))
    write('src/old/p.ts', importing('./z.ts'))
    moved([A, Z])
  })
  assert.equal(bare.code, 0, bare.out)
  const shim = branch([`${A} -> ${Z} -> ${B} -> ${A}`], () => {
    git('mv', A, Z)
    write(A, `export * from './z.ts'\n`)
    moved([A, Z])
  })
  assert.equal(shim.code, 0, shim.out)
})

test('a moved file with a new import is refused', () => {
  const res = branch([`${B} -> ${Z} -> ${B}`, `${C} -> ${Z} -> ${C}`], () => {
    git('mv', A, Z)
    write(B, importing('./z.ts'))
    write(C, importing('./z.ts'))
    write('src/old/p.ts', importing('./z.ts'))
    moved([A, Z])
  })
  assert.equal(res.code, 1, res.out)
  assert.match(res.out, /allowedCycles \+ src\/old\/c\.ts -> src\/old\/z\.ts -> src\/old\/c\.ts/)
  assert.doesNotMatch(res.out, /allowedCycles \+ src\/old\/b\.ts/)
})

test('two base files merged into one do not lend it a cycle neither had', () => {
  // Base: p -> a -> c. Merging p and c into z makes z -> a -> z.
  const res = branch([OLD, `${A} -> ${Z} -> ${A}`], () => {
    git('rm', '-q', C, 'src/old/p.ts')
    write(Z, importing('./a.ts'))
    write(A, importing('./b.ts', './z.ts'))
    moved([C, Z], ['src/old/p.ts', Z])
  })
  assert.equal(res.code, 1, res.out)
  assert.match(res.out, /allowedCycles \+ src\/old\/a\.ts -> src\/old\/z\.ts/)
})
