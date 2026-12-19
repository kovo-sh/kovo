import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { main } from '../scripts/check-adt-boundary-bans.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const SCRIPT = resolve(import.meta.dirname, '../scripts/check-adt-boundary-bans.mts')
const SERVER = 'src/server'
const CHECKER = 'scripts/check-adt-boundary-bans.mts'
const CHECKER_CODE = 'export const fixtureChecker = true\n'
const BASELINE_START = '\n/* ADT boundary bans baseline\n'
const BASELINE_END = '\n*/\n'
const RAW_BRACKETS = String.raw`'::1'.replace(/^\[|\]$/g, '')`

interface CliResult {
  status: number | null
  stdout: string
  stderr: string
}

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-adt-boundary-bans-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const write = (path: string, source: string) => {
    const file = join(root, path)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, source)
  }
  return {
    root,
    write,
    setBaseline(files: Record<string, number>) {
      write(
        CHECKER,
        `${CHECKER_CODE}${BASELINE_START}${JSON.stringify({ version: 1, files })}${BASELINE_END}`,
      )
    },
    checker() {
      return readFileSync(join(root, CHECKER), 'utf8')
    },
    /** The real CLI as a child process; async so the independent fixture tests overlap their spawns. */
    spawnCli(...args: string[]): Promise<CliResult> {
      return new Promise((done, fail) => {
        const { child } = spawnDisposable(t, process.execPath, [SCRIPT, '--root', root, ...args], {
          stdio: ['ignore', 'pipe', 'pipe'],
        })
        let stdout = ''
        let stderr = ''
        child.stdout!.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
        child.stderr!.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk))
        child.on('error', fail)
        child.on('close', status => done({ status, stdout, stderr }))
      })
    },
    run(...args: string[]): Promise<CliResult> {
      return runCliInProcess(main, ['--root', root, ...args])
    },
  }
}

// Every test builds its own mkdtemp fixture (or only reads the worktree), so they run concurrently.
describe('check-adt-boundary-bans', { concurrency: true }, () => {
  test('the real CLI rejects every banned pattern in new production files', async t => {
    const repo = fixture(t)
    repo.setBaseline({})
    repo.write(`${SERVER}/new-brackets.ts`, `export const host = ${RAW_BRACKETS}`)
    repo.write(
      `${SERVER}/new-headers.ts`,
      `export const read = (headers: Record<string, string> | undefined, name: string) => headers?.[name.toLowerCase()]
export const alsoRead = (headers: Record<string, string>, x: string) => headers[x.toLowerCase()]`,
    )
    repo.write(
      `${SERVER}/kernel/new-params.ts`,
      `export const read = (req: { query: string; body: string }) => [
  new URLSearchParams(req.query),
  new URLSearchParams(req.body),
]`,
    )
    repo.write(
      `${SERVER}/new-body.ts`,
      `const capture = { body: 'prefix', bodyTruncated: true }
export const raw = capture.body`,
    )

    const result = await repo.spawnCli()
    assert.equal(result.status, 1, result.stderr)
    assert.match(result.stderr, /new-brackets\.ts:1 \[raw-bracket-strip\]/)
    assert.match(result.stderr, /new-headers\.ts:1 \[case-sensitive-header-index\]/)
    assert.match(result.stderr, /new-headers\.ts:2 \[case-sensitive-header-index\]/)
    assert.match(result.stderr, /new-params\.ts:2 \[adhoc-form-urlsearchparams\]/)
    assert.match(result.stderr, /new-params\.ts:3 \[adhoc-form-urlsearchparams\]/)
    assert.match(result.stderr, /new-body\.ts:2 \[raw-body-truncated-bypass\]/)

    const before = repo.checker()
    assert.equal((await repo.run('--write-baseline')).status, 1)
    assert.equal(repo.checker(), before)
  })

  test('core and tests are exempt, while unrelated lookalikes pass', async t => {
    const repo = fixture(t)
    repo.setBaseline({})
    const exempt = `export const host = ${RAW_BRACKETS}
export const read = (headers: Record<string, string>, name: string) => headers[name.toLowerCase()]
export const decode = (body: string) => new URLSearchParams(body)
export const raw = { body: 'prefix', bodyTruncated: true }.body`
    repo.write(`${SERVER}/core/kernel/canonical.ts`, exempt)
    repo.write(`${SERVER}/kernel/tests/fixture.ts`, exempt)
    repo.write(`${SERVER}/kernel/fixture.test.ts`, exempt)
    repo.write('tests/external.ts', exempt)
    repo.write(
      `${SERVER}/kernel/clean.ts`,
      `// headers[name.toLowerCase()] and new URLSearchParams(request.body) are source examples.
const metadata = { bodyTruncated: true }
const payload = { body: 'complete' }
const slots = { name: 'x' }
export const raw = payload.body
export const hadCut = metadata.bodyTruncated
export const unrelated = slots['NAME'.toLowerCase()]
export const params = new URLSearchParams([['key', 'value']])
export const record = new URLSearchParams({ key: 'value' })
export const empty = new URLSearchParams()`,
    )
    repo.write(
      `${SERVER}/outside-kernel.ts`,
      'export const read = (query: string) => new URLSearchParams(query)',
    )

    const result = await repo.spawnCli()
    assert.equal(result.status, 0, result.stderr)
    const exitCode = process.exitCode
    assert.equal(main(['--root', repo.root]), 0)
    assert.equal(process.exitCode, exitCode)
  })

  test('the body rule resolves re-exported receiver types, including optional and union members', async t => {
    const repo = fixture(t)
    repo.setBaseline({})
    repo.write(
      `${SERVER}/core/capture.ts`,
      `export interface Capture { body: string; bodyTruncated?: boolean }
export interface Complete { body: string }
export declare function fetchCapture(): Promise<Capture>`,
    )
    repo.write(
      `${SERVER}/capture-types.ts`,
      "export { type Capture, type Complete, fetchCapture } from './core/capture.ts'",
    )
    repo.write(
      `${SERVER}/body-types.ts`,
      `import { type Capture, type Complete, fetchCapture } from './capture-types.ts'
export const read = (capture: Capture | Complete | undefined) => capture?.['body']
export const clean = (capture: Complete) => capture.body
export const fetchRaw = async () => (await fetchCapture()).body
export const castRaw = (capture: Capture) => (capture as { body: string }).body`,
    )
    const result = await repo.run()
    assert.equal(result.status, 1, result.stderr)
    assert.match(result.stderr, /body-types\.ts:2 \[raw-body-truncated-bypass\]/)
    assert.doesNotMatch(result.stderr, /body-types\.ts:3/)
    assert.match(result.stderr, /body-types\.ts:4 \[raw-body-truncated-bypass\]/)
    assert.match(result.stderr, /body-types\.ts:5 \[raw-body-truncated-bypass\]/)
  })

  test('the clipped stored-body preview never crosses into the kernel or the prove host', async t => {
    const repo = fixture(t)
    repo.setBaseline({})
    const crossing = `import type { ClippedBodyPreview } from '../../core/http/sealed-stored-body.ts'
export const text = (p: ClippedBodyPreview) => p.clippedText
export const keyed = (p: { clippedText: string }) => p['clippedText']`
    repo.write(`${SERVER}/kernel/oracles/new-oracle.ts`, crossing)
    repo.write(`${SERVER}/verify/coding-prove/new-arm.ts`, crossing)
    // Display, storage and engine hydration may read the preview explicitly (marked clipped there).
    repo.write(`${SERVER}/engine/hydrate.ts`, crossing)
    repo.write(`${SERVER}/core/http/sealed-stored-body.ts`, crossing)
    repo.write(
      `${SERVER}/verify/coding-prove/clean.ts`,
      'export const body = (b: { text: string }) => b.text',
    )
    const result = await repo.run()
    assert.equal(result.status, 1, result.stderr)
    for (const file of ['kernel/oracles/new-oracle.ts', 'verify/coding-prove/new-arm.ts']) {
      for (const line of [1, 2, 3])
        assert.match(
          result.stderr,
          new RegExp(`${file}:${line} \\[clipped-body-preview-crossing\\]`),
        )
    }
    assert.doesNotMatch(
      result.stderr,
      /engine\/hydrate\.ts|sealed-stored-body\.ts|coding-prove\/clean\.ts/,
    )
  })

  test('C111 tier firewall: HostVerifiedPremise stays with its minters; lower tiers never reach the confirm seam', async t => {
    const repo = fixture(t)
    repo.setBaseline({})
    const premise = `import type { HostVerifiedPremise } from '../../../shared/brands.ts'
export type P = HostVerifiedPremise<'role'>`
    const lower = `import type { PolicyCorroboratedVerdict, WireHitUnboundCandidate } from '../../shared/brands.ts'
export type J = PolicyCorroboratedVerdict<{ readonly confirmed: boolean }>
export type S = WireHitUnboundCandidate`
    repo.write(`${SERVER}/core/host-verified-premise.ts`, premise)
    repo.write(`${SERVER}/verify/leads/forged-premise.ts`, premise)
    repo.write(`${SERVER}/verify/finding-sink.ts`, lower)
    repo.write(`${SERVER}/verify/leads/telemetry.ts`, lower)
    const result = await repo.run()
    assert.equal(result.status, 1, result.stderr)
    for (const line of [1, 2]) {
      assert.match(
        result.stderr,
        new RegExp(`verify/leads/forged-premise\\.ts:${line} \\[host-verified-premise-mint\\]`),
      )
    }
    for (const line of [1, 2, 3]) {
      assert.match(
        result.stderr,
        new RegExp(`verify/finding-sink\\.ts:${line} \\[lower-tier-verdict-crossing\\]`),
      )
    }
    assert.doesNotMatch(result.stderr, /core\/host-verified-premise\.ts|leads\/telemetry\.ts/)
  })

  test('C111 W2-Brands: a premise hostVerified flag is written only through the minter', async t => {
    const repo = fixture(t)
    repo.setBaseline({})
    repo.write(
      `${SERVER}/verify/leads/forged-flag.ts`,
      `export const a = { kind: 'whitebox_guard', hostVerified: true }
export const b = { 'hostVerified': (true as const) }
export type T = { readonly hostVerified: true }
export const c = (v: { hostVerified: boolean }) => v.hostVerified === true`,
    )
    repo.write(
      `${SERVER}/verify/leads/minted-flag.ts`,
      `import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'
export const a = { kind: 'whitebox_guard', hostVerified: attestHostVerifiedPremise('whitebox_guard') }`,
    )
    repo.write(
      `${SERVER}/core/host-verified-premise.ts`,
      `export const minted = { hostVerified: true }`,
    )
    const result = await repo.run()
    assert.equal(result.status, 1, result.stderr)
    for (const line of [1, 2]) {
      assert.match(
        result.stderr,
        new RegExp(`verify/leads/forged-flag\\.ts:${line} \\[structural-host-verified-write\\]`),
      )
    }
    assert.doesNotMatch(
      result.stderr,
      /forged-flag\.ts:[34] |minted-flag\.ts|^\s*src\/server\/core\/host-verified-premise\.ts/m,
    )
  })

  test('the exported main checks the worktree against its production baseline', () => {
    assert.equal(main([]), 0)
  })

  test('initialization and shrinking preserve the per-file allowance', async t => {
    const repo = fixture(t)
    const tracked = `${SERVER}/tracked.ts`
    const retired = `${SERVER}/retired.ts`
    const raw = (count: number) =>
      `export const values = [${Array(count).fill(RAW_BRACKETS).join(', ')}]`
    repo.write(tracked, raw(2))
    repo.write(retired, raw(1))
    repo.write(CHECKER, CHECKER_CODE)

    assert.equal((await repo.run()).status, 2)
    const initialize = await repo.run('--write-baseline')
    assert.equal(initialize.status, 0, initialize.stderr)
    const seeded = JSON.stringify({ version: 1, files: { [retired]: 1, [tracked]: 2 } }, null, 2)
    assert.equal(repo.checker(), `${CHECKER_CODE}${BASELINE_START}${seeded}${BASELINE_END}`)
    assert.equal((await repo.run()).status, 0)

    repo.write(tracked, raw(1))
    repo.write(retired, raw(0))
    assert.equal((await repo.run()).status, 0)
    assert.equal((await repo.run('--write-baseline')).status, 0)
    const shrunk = JSON.stringify({ version: 1, files: { [tracked]: 1 } }, null, 2)
    assert.equal(repo.checker(), `${CHECKER_CODE}${BASELINE_START}${shrunk}${BASELINE_END}`)

    const before = repo.checker()
    repo.write(tracked, raw(2))
    const check = await repo.run()
    assert.equal(check.status, 1, check.stderr)
    assert.match(check.stderr, /tracked\.ts: violation count rose 1 -> 2/)
    assert.equal((await repo.run('--write-baseline')).status, 1)
    assert.equal(repo.checker(), before)
  })
})
