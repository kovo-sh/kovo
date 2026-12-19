/**
 * check-worker-brief.mjs seam-caller lease advisories (SEAM_CALLER_WARN): real-process CLI runs against a
 * hermetic temp repo root. Advisory by default (exit 0); `--strict-callers` turns warnings into exit 1.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LINT = join(REPO_ROOT, 'scripts', 'check-worker-brief.mjs')

const root = mkdtempSync(join(tmpdir(), 'brief-seam-warn-'))
after(() => rmSync(root, { recursive: true, force: true }))

function seed(path: string, lines: number): void {
  mkdirSync(dirname(join(root, path)), { recursive: true })
  writeFileSync(
    join(root, path),
    Array.from({ length: lines }, (_, i) => `// ${i}`).join('\n') + '\n',
  )
}
seed('src/server/verify/coding-prove/prove-host-settlement.ts', 10)
seed('src/server/verify/coding-prove/prove-quiet-window.ts', 10)
seed('src/server/verify/coding-prove/oracle-spec-tenancy.ts', 10)
seed('src/server/kernel/oracles/existing.ts', 10)
seed('src/server/big.ts', 760)
seed('src/server/medium.ts', 749)

let n = 0
function run(lease: string[], ...flags: string[]) {
  const brief = join(root, `brief-${(n += 1)}.md`)
  const body = [
    '# Stream',
    '',
    '## Strictly Scoped File Lease',
    '',
    ...lease.map(p => `- \`${p}\``),
    '',
    '## Next',
    '- `src/server/ignored.ts`',
  ]
  writeFileSync(brief, body.join('\n') + '\n')
  const r = spawnSync(process.execPath, [LINT, brief, '--repo-root', root, ...flags], {
    encoding: 'utf8',
  })
  const warns = r.stderr.split('\n').filter(l => l.includes('SEAM_CALLER_WARN'))
  return { status: r.status, stdout: r.stdout, warns }
}

describe('check-worker-brief SEAM_CALLER_WARN', () => {
  it('new kernel oracle without reject-codes warns; leased reject-lattice or reject-codes clears it', () => {
    const r = run(['src/server/kernel/oracles/fresh.ts'])
    assert.equal(r.status, 0)
    assert.equal(r.warns.length, 1)
    assert.match(r.warns[0]!, /new-oracle-reject-codes src\/server\/kernel\/oracles\/fresh\.ts/)
    assert.equal(
      run(['src/server/kernel/oracles/fresh.ts', 'src/server/verify/leads/reject-lattice.ts']).warns
        .length,
      0,
    )
    assert.equal(
      run(['src/server/kernel/oracles/fresh.ts', 'src/server/verify/leads/reject-codes/x.ts']).warns
        .length,
      0,
    )
    assert.equal(run(['src/server/kernel/oracles/existing.ts']).warns.length, 0)
  })

  it('oracle-spec file needs the split-parity test', () => {
    const r = run(['src/server/verify/coding-prove/oracle-spec-tenancy.ts'])
    assert.equal(r.status, 0)
    assert.match(r.warns.join('\n'), /oracle-spec-parity/)
    const ok = run([
      'src/server/verify/coding-prove/oracle-spec-tenancy.ts',
      'tests/oracle-spec-registry-split-parity.test.ts',
    ])
    assert.equal(ok.warns.length, 0)
  })

  it('settlement routing needs prove-quiet-window.ts', () => {
    for (const f of ['prove-oracle-routing.ts', 'prove-host-settlement.ts']) {
      const r = run([`src/server/verify/coding-prove/${f}`])
      assert.match(r.warns.join('\n'), /settlement-kind-switch/)
      assert.equal(
        run([
          `src/server/verify/coding-prove/${f}`,
          'src/server/verify/coding-prove/prove-quiet-window.ts',
        ]).warns.length,
        0,
      )
    }
  })

  it('files at >= 750 lines need a new sibling file in the lease', () => {
    const r = run(['src/server/big.ts'])
    assert.match(r.warns.join('\n'), /near-line-ceiling src\/server\/big\.ts: 760 lines/)
    assert.equal(run(['src/server/big.ts', 'src/server/big-helpers.ts']).warns.length, 0)
    assert.equal(run(['src/server/medium.ts']).warns.length, 0)
  })

  it('--strict-callers exits 1 on a warning and 0 when companions are leased', () => {
    assert.equal(run(['src/server/big.ts'], '--strict-callers').status, 1)
    assert.equal(
      run(['src/server/big.ts', 'src/server/new-sibling.ts'], '--strict-callers').status,
      0,
    )
  })

  it('leaves the default OK output and --json verdict unchanged', () => {
    const plain = run(['src/server/big.ts'])
    assert.match(plain.stdout, /\[check-worker-brief\] OK /)
    const json = run(['src/server/big.ts'], '--json')
    assert.equal(JSON.parse(json.stdout).ok, true)
    assert.equal(json.status, 0)
  })

  it('briefs without a lease section emit no warnings', () => {
    const brief = join(root, 'no-lease.md')
    writeFileSync(brief, '# Stream\n- `src/server/big.ts`\n')
    const r = spawnSync(process.execPath, [LINT, brief, '--repo-root', root, '--strict-callers'], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0)
    assert.doesNotMatch(r.stderr, /SEAM_CALLER_WARN/)
  })
})
