/**
 * `tests/helpers/run-cli-in-process.ts` contract: (1) hermetic scoping of stdout / stderr / exit / exitCode / env / cwd
 * / stdin with full restore, and (2) one real-process spawn per migrated CLI proving the in-process twin returns the
 * byte-identical `{ status, stdout, stderr }`. Every case uses an output with no wall-clock field, so equality is exact.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main as adtPrimitiveDebtMain } from '../scripts/check-adt-primitive-debt.mts'
import { main as hostOrderWindowMain } from '../scripts/check-host-order-window.ts'
import { main as kernelEvidenceFirewallMain } from '../scripts/check-kernel-evidence-firewall.ts'
import {
  BASELINE_FILE as IDENTITY_BASELINE_FILE,
  main as kernelIdentityPrimitivesMain,
  MANIFEST_FILE,
  OUTCOME_FILE,
  PRIMITIVE_FILE,
} from '../scripts/check-kernel-identity-primitives.ts'
import { main as losslessBindingFirewallMain } from '../scripts/check-lossless-binding-firewall.ts'
import { main as noSemanticRegexMain } from '../scripts/check-no-semantic-regex.ts'
import { type CliMain, runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function fixture(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cli-parity-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

describe('runCliInProcess: hermetic scoping', () => {
  it('captures console and raw stream writes and maps a returned exit code', async () => {
    const r = await runCliInProcess(
      argv => {
        console.log('log %s', argv.join(','))
        process.stdout.write(Buffer.from('raw-out\n'))
        console.error('err')
        process.stderr.write('raw-err\n')
        return 3
      },
      ['a', 'b'],
    )
    assert.deepEqual(r, { status: 3, stdout: 'log a,b\nraw-out\n', stderr: 'err\nraw-err\n' })
  })

  it('maps process.exit (and process.exitCode on a void main) without exiting, then restores both', async () => {
    const realExit = process.exit
    const exited = await runCliInProcess(() => {
      console.log('before')
      process.exit(7)
    }, [])
    assert.deepEqual(exited, { status: 7, stdout: 'before\n', stderr: '' })
    assert.equal(process.exit, realExit)
    const viaCode = await runCliInProcess(() => {
      process.exitCode = 4
    }, [])
    assert.equal(viaCode.status, 4)
    const bare = await runCliInProcess(() => {
      process.exitCode = 5
      process.exit()
    }, [])
    assert.equal(bare.status, 5)
    assert.equal(process.exitCode, undefined)
    assert.equal((await runCliInProcess(async () => undefined, [])).status, 0)
  })

  it('scopes env (overlay + delete), cwd and stdin, and restores them even when main mutates them', async () => {
    const dir = fixture({ 'marker.txt': 'x' })
    process.env.KOVO_RCIP_KEEP = 'keep'
    try {
      const cwd = process.cwd()
      const r = await runCliInProcess(
        async () => {
          console.log(
            `${process.env.KOVO_RCIP_SET}|${process.env.KOVO_RCIP_KEEP ?? 'unset'}|${process.cwd()}`,
          )
          let input = ''
          for await (const chunk of process.stdin) input += String(chunk)
          console.log(input)
          process.env.KOVO_RCIP_LEAK = 'leak'
          process.chdir(tmpdir())
        },
        [],
        { cwd: dir, env: { KOVO_RCIP_SET: 'set', KOVO_RCIP_KEEP: undefined }, stdin: 'piped' },
      )
      assert.equal(r.stdout, `set|unset|${dir}\npiped\n`)
      assert.equal(process.cwd(), cwd)
      assert.equal(process.env.KOVO_RCIP_SET, undefined)
      assert.equal(process.env.KOVO_RCIP_LEAK, undefined)
      assert.equal(process.env.KOVO_RCIP_KEEP, 'keep')
      const empty = await runCliInProcess(async () => {
        let n = 0
        for await (const _ of process.stdin) n += 1
        return n
      }, [])
      assert.equal(empty.status, 0, 'an omitted stdin is empty and already ended')
    } finally {
      delete process.env.KOVO_RCIP_KEEP
    }
  })

  it('re-raises a non-exit throw after restoring every global', async () => {
    const descriptors = () => ({
      write: Object.getOwnPropertyDescriptor(process.stdout, 'write'),
      errWrite: Object.getOwnPropertyDescriptor(process.stderr, 'write'),
      exit: Object.getOwnPropertyDescriptor(process, 'exit'),
      stdin: Object.getOwnPropertyDescriptor(process, 'stdin'),
    })
    const before = descriptors()
    await assert.rejects(
      runCliInProcess(() => {
        throw new Error('boom')
      }, []),
      /boom/,
    )
    assert.deepEqual(descriptors(), before)
  })

  it('serializes overlapping runs so captures never interleave', async () => {
    const slow: CliMain = async () => {
      console.log('a1')
      await new Promise(r => setTimeout(r, 20))
      console.log('a2')
    }
    const fast: CliMain = () => void console.log('b')
    const [a, b] = await Promise.all([runCliInProcess(slow, []), runCliInProcess(fast, [])])
    assert.equal(a.stdout, 'a1\na2\n')
    assert.equal(b.stdout, 'b\n')
  })
})

interface ParityCase {
  readonly script: string
  readonly main: CliMain
  readonly argv: (root: string) => readonly string[]
  /** Write cases build a fresh root per run; read-only cases memoize one root (their output may print its path). */
  readonly root: () => string
}

const HOST_ORDER_MONOLITH = 'src/server/fixture-verdict-monolith.ts'
const IDENTITY_K = 'src/server/kernel/k.ts'

function identityRoot(): string {
  const root = fixture({
    [IDENTITY_K]: `export const T = new Set(['anon'])\n`,
    [MANIFEST_FILE]: JSON.stringify({ version: 1, files: [IDENTITY_K] }),
    [IDENTITY_BASELINE_FILE]: JSON.stringify({
      version: 1,
      description: 'fixture',
      primitive: PRIMITIVE_FILE,
      pins: { anonLabelTable: { [IDENTITY_K]: 3 }, anonLabelCompare: {}, tolerantIdentity: {} },
    }),
  })
  for (const rel of [PRIMITIVE_FILE, OUTCOME_FILE]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    copyFileSync(join(REPO, rel), join(root, rel))
  }
  return root
}

const sharedEmpty = (() => {
  let root: string | null = null
  return () => (root ??= fixture({}))
})()

const CASES: Readonly<Record<string, ParityCase>> = {
  'check-host-order-window --write-baseline (scan + shrink-only refusal)': {
    script: 'scripts/check-host-order-window.ts',
    main: hostOrderWindowMain,
    argv: root => ['--root', root, '--write-baseline'],
    root: () =>
      fixture({
        'scripts/kernel-manifest.json': JSON.stringify({
          version: 1,
          files: [HOST_ORDER_MONOLITH],
        }),
        'scripts/host-order-window-baseline.json': `${JSON.stringify({ version: 1, description: 'fixture', sites: {} })}\n`,
        [HOST_ORDER_MONOLITH]:
          'export const f = (p: { seq: number }, q: { seq: number }) => p.seq < q.seq\n',
      }),
  },
  'check-kernel-identity-primitives --write-baseline (scan + prune)': {
    script: 'scripts/check-kernel-identity-primitives.ts',
    main: kernelIdentityPrimitivesMain,
    argv: root => ['--root', root, '--write-baseline'],
    root: identityRoot,
  },
  'check-lossless-binding-firewall human FAIL report (scan)': {
    script: 'scripts/check-lossless-binding-firewall.ts',
    main: losslessBindingFirewallMain,
    argv: root => ['--root', root],
    root: (() => {
      let root: string | null = null
      return () =>
        (root ??= fixture({
          'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [] }),
          'scripts/lossless-binding-pending.json': JSON.stringify({
            version: 1,
            description: 'fixture',
            pending: {},
          }),
          'src/server/verify/coding-prove/lossy.ts':
            "export const q = (u: URL) => u.searchParams.get('id')\n",
        }))
    })(),
  },
  'check-lossless-binding-firewall usage error (exit 2, no process.exit)': {
    script: 'scripts/check-lossless-binding-firewall.ts',
    main: losslessBindingFirewallMain,
    argv: () => ['--bogus'],
    root: sharedEmpty,
  },
  'check-kernel-evidence-firewall config failure (fail closed)': {
    script: 'scripts/check-kernel-evidence-firewall.ts',
    main: kernelEvidenceFirewallMain,
    argv: root => ['--json', '--root', root],
    root: sharedEmpty,
  },
  'check-no-semantic-regex missing ratchet (fail closed)': {
    script: 'scripts/check-no-semantic-regex.ts',
    main: noSemanticRegexMain,
    argv: root => ['--root', root],
    root: (() => {
      let root: string | null = null
      return () =>
        (root ??= fixture({ 'src/server/engine/a.ts': 'export const A = /admin|owner/\n' }))
    })(),
  },
  'check-adt-primitive-debt --rank (scan)': {
    script: 'scripts/check-adt-primitive-debt.mts',
    main: adtPrimitiveDebtMain,
    argv: root => ['--root', root, '--rank'],
    root: (() => {
      let root: string | null = null
      return () =>
        (root ??= fixture({
          'src/server/engine/flags.ts':
            'export interface Gate {\n  isBlocked?: boolean\n  blockedReason?: string\n}\n',
        }))
    })(),
  },
}

describe('runCliInProcess == real process (byte-identical status / stdout / stderr)', () => {
  for (const [name, c] of Object.entries(CASES))
    it(name, async () => {
      const spawnRoot = c.root()
      const spawned = spawnSync(process.execPath, [c.script, ...c.argv(spawnRoot)], {
        cwd: REPO,
        encoding: 'utf8',
        timeout: 30_000,
      })
      assert.equal(spawned.error, undefined, String(spawned.error))
      const inProcess = await runCliInProcess(c.main, c.argv(c.root()), { cwd: REPO })
      assert.deepEqual(inProcess, {
        status: spawned.status,
        stdout: spawned.stdout,
        stderr: spawned.stderr,
      })
      assert.ok(
        inProcess.stdout.length + inProcess.stderr.length > 0,
        'parity must never hold vacuously',
      )
    })
})
