/**
 * Real process: `scripts/unwired-baseline.json` `ticketedAdditions` is shrink-only relative to the merge base
 * (scripts/lib/unwired-ticket-gate.mts). A branch that appends a new `{ key, owner, ticket, expires }` row fails
 * check-unwired's base-relative ratchet (`KOVO_GATE_BASE_REF`) and is never carried onto the base copy by the
 * merge-train generated reset, unless a commit in base..head carries `Allow-unwired-ticket: <ticket>` (or the
 * manual-maintenance `--allow-new-ticketed-addition` opt-in). Rows already on base and prunes pass untouched.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BASELINE = 'scripts/unwired-baseline.json'
const OLD = { key: 'src/a.ts::old', owner: 'w-old', ticket: 'T-OLD', expires: '2099-01-01' }
const NEW = { key: 'src/b.ts::fresh', owner: 'w-new', ticket: 'T-NEW', expires: '2099-01-01' }

type Row = typeof OLD
const doc = (rows: readonly Row[]) =>
  `${JSON.stringify(
    {
      version: 1,
      allowedCycles: [],
      keepUnwired: [],
      baselinedExports: rows.map(r => r.key).sort(),
      ticketedAdditions: rows,
    },
    null,
    2,
  )}\n`

function repo(t: TestContext, branchRows: readonly Row[], message: string) {
  const sandbox = mkdtempSync(join(tmpdir(), 'unwired-ticket-gate-'))
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  // Ambient GIT_* (a hook's / gate's GIT_DIR) and KOVO_* never leak into the fixture repo or the spawned scripts.
  const env = hermeticHostEnv(join(sandbox, 'host'), {
    KOVO_GATE_BASE_REF: 'main',
    KOVO_POOL_OFF: '1',
  })
  const dir = join(sandbox, 'repo')
  mkdirSync(dir)
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: dir,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(dir, 'scripts'))
  writeFileSync(join(dir, BASELINE), doc([OLD]))
  git('add', '-A')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-qb', 'agents/feat')
  writeFileSync(join(dir, BASELINE), doc(branchRows))
  git('add', '-A')
  git('commit', '-q', '--allow-empty', '-m', message)
  return { dir, env, base, tip: git('rev-parse', 'HEAD'), git }
}

function checkUnwired(r: ReturnType<typeof repo>, ...extra: string[]) {
  const p = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts/check-unwired.ts'), '--root', r.dir, ...extra],
    { cwd: r.dir, env: r.env, encoding: 'utf8' },
  )
  return { code: p.status, out: `${p.stdout}\n${p.stderr}` }
}

/** The merge-train generated reset CLI on base..tip with a no-op regen: the baseline at the normalized tip. */
function trainReset(r: ReturnType<typeof repo>) {
  const p = spawnSync(
    process.execPath,
    [
      join(ROOT, 'scripts/lib/merge-train-generated-reset.mts'),
      ...['--repo', r.dir, '--base', r.base, '--tip', r.tip, '--branch', 'agents/feat'],
    ],
    {
      cwd: r.dir,
      env: {
        ...r.env,
        KOVO_MANIFEST_UNWIRED_REGEN_CMD: JSON.stringify([process.execPath, '-e', '']),
      },
      encoding: 'utf8',
    },
  )
  assert.equal(p.status, 0, `${p.stdout}\n${p.stderr}`)
  const tip = p.stdout.trim().split('\n').at(-1)!
  const keys = (
    JSON.parse(r.git('show', `${tip}:${BASELINE}`)) as { ticketedAdditions?: Row[] }
  ).ticketedAdditions?.map(x => x.key)
  return { keys, stderr: p.stderr }
}

test('(a) a new ticketedAdditions row without an Allow-unwired-ticket trailer fails check-unwired', t => {
  const r = repo(t, [OLD, NEW], 'feat: park an export')
  const res = checkUnwired(r)
  assert.equal(res.code, 1, res.out)
  assert.match(
    res.out,
    /ticketedAdditions \+ src\/b\.ts::fresh \(ticket T-NEW: no 'Allow-unwired-ticket: T-NEW'/,
  )
  // A trailer naming a different ticket authorizes nothing.
  const other = repo(t, [OLD, NEW], 'feat: park\n\nAllow-unwired-ticket: T-OTHER')
  assert.equal(checkUnwired(other).code, 1)
})

test('(a) the merge-train reset never carries an unauthorized new row onto the base copy', t => {
  const { keys, stderr } = trainReset(repo(t, [OLD, NEW], 'feat: park an export'))
  assert.deepEqual(keys, [OLD.key])
  assert.match(
    stderr,
    /GENERATED_RESET_TICKET_REFUSED field=ticketedAdditions key=src\/b\.ts::fresh ticket=T-NEW/,
  )
})

test('(b) a matching Allow-unwired-ticket trailer admits the new row in both gates', t => {
  const msg = 'feat: park an export\n\nAllow-unwired-ticket: T-NEW\nCo-Authored-By: x <x@x>'
  const res = checkUnwired(repo(t, [OLD, NEW], msg))
  assert.doesNotMatch(res.out, /ticketedAdditions \+/)
  assert.equal(res.code, 0, res.out)
  const { keys } = trainReset(repo(t, [OLD, NEW], msg))
  assert.deepEqual(keys, [OLD.key, NEW.key])
})

test('(b) the manual --allow-new-ticketed-addition opt-in admits the row without a trailer', t => {
  const res = checkUnwired(repo(t, [OLD, NEW], 'chore: manual'), '--allow-new-ticketed-addition')
  assert.equal(res.code, 0, res.out)
})

test('(c) base rows and prunes pass with zero friction', t => {
  for (const rows of [[OLD], []]) {
    const res = checkUnwired(repo(t, rows, 'chore: touch baseline'))
    assert.doesNotMatch(res.out, /baseline raised above/, res.out)
    assert.equal(res.code, 0, res.out)
  }
})
