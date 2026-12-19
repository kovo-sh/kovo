/**
 * Rule 9 (`raw-json-parse`) of `scripts/check-lossless-binding-firewall.ts`: every reference to `JSON.parse` in the
 * scanned proof-binding scope folds a repeated key last-wins, so a direct call and an alias (`const p = JSON.parse;
 * p(body)`) are both caught fail-closed, the reviewed decode leaf is exempt, and the separate shrink-only baseline
 * (`scripts/lossless-binding-firewall-pending.json`) only ever lowers. The ratchet is driven through the real script.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  JSON_PARSE_PENDING_FILE,
  main,
  scanRawJsonParse,
} from '../scripts/check-lossless-binding-firewall.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PROVE_REL = 'src/server/verify/coding-prove/bind.ts'
const LEAF_REL = 'src/server/kernel/support/json-leaves.ts'

const lines = (src: string, rel = PROVE_REL): number[] =>
  scanRawJsonParse(rel, src).map(f => f.line)

describe('lossless-binding firewall rule 9: raw JSON.parse', () => {
  it('catches a direct call and an aliased call', () => {
    assert.deepEqual(lines('export const a = (body: string) => JSON.parse(body)\n'), [1])
    assert.deepEqual(
      lines('const p = JSON.parse\nexport const b = (body: string) => p(body)\n'),
      [1],
      'the alias site is the finding: the later p(body) call reads the folded decode',
    )
  })

  it('catches every other spelling of the reference', () => {
    const src = [
      "const viaElement = JSON['parse']", // 1
      'const { parse } = JSON', // 2
      'const { parse: renamed } = JSON', // 3
      'const J = JSON', // 4
      'const viaNamespaceAlias = J.parse', // 5
      'const viaGlobal = globalThis.JSON.parse', // 6
      'const viaCallback = (xs: string[]) => xs.map(JSON.parse)', // 7
      "const k = 'parse'", // 8
      'const viaConstKey = JSON[k]', // 9
      'const viaParens = (JSON).parse', // 10
      'const viaOptional = JSON?.parse', // 11
    ].join('\n')
    assert.deepEqual(lines(src), [1, 2, 3, 5, 6, 7, 9, 10, 11])
  })

  it('ignores non-parse members, other receivers, comments and the reviewed decode leaf', () => {
    const src = [
      '// JSON.parse folds a repeated key',
      'const s = JSON.stringify({})',
      'const other = { parse: (t: string) => t }',
      'const viaOther = other.parse(s)',
      "const text = 'JSON.parse(body)'",
    ].join('\n')
    assert.deepEqual(lines(src), [])
    assert.deepEqual(lines('export const d = (t: string) => JSON.parse(t)\n', LEAF_REL), [])
  })
})

describe('lossless-binding firewall rule 9: in-process main shrink-only ratchet', () => {
  const roots: string[] = []
  after(() => {
    for (const root of roots) rmSync(root, { recursive: true, force: true })
  })

  const fixture = (): string => {
    const root = mkdtempSync(join(tmpdir(), 'llb-json-parse-'))
    roots.push(root)
    const write = (rel: string, text: string): void => {
      mkdirSync(join(root, dirname(rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [LEAF_REL] }))
    write(
      'scripts/lossless-binding-pending.json',
      JSON.stringify({ version: 1, description: 'fixture', pending: {} }),
    )
    write(
      PROVE_REL,
      [
        'export const direct = (body: string): unknown => JSON.parse(body)',
        'const p = JSON.parse',
        'export const aliased = (body: string): unknown => p(body)',
        '',
      ].join('\n'),
    )
    write(LEAF_REL, 'export const leaf = (t: string): unknown => JSON.parse(t)\n')
    return root
  }
  const run = async (root: string, ...args: string[]) => {
    const r = await runCliInProcess(main, ['--json', '--root', root, ...args])
    const report = JSON.parse(r.stdout) as {
      ok: boolean
      errors: string[]
      findings: unknown[]
      rawJsonParseCounts: Record<string, number>
    }
    return { status: r.status, report }
  }
  const setBaseline = (root: string, pending: Record<string, number>): void =>
    writeFileSync(
      join(root, JSON_PARSE_PENDING_FILE),
      JSON.stringify({ version: 1, description: 'fixture', pending }),
    )

  it('fails closed on a direct and an aliased call with no baseline file', async () => {
    const root = fixture()
    const { status, report } = await run(root)
    assert.equal(status, 1)
    assert.deepEqual(report.rawJsonParseCounts, { [PROVE_REL]: 2 }, 'the leaf is exempt')
    assert.deepEqual(report.findings, [], 'rule 9 rides its own baseline, apart from rules 1-8')
    assert.deepEqual(report.errors, [
      `${PROVE_REL}: 2 raw JSON.parse reference(s) in a file outside the ratchet [1:raw-json-parse, 2:raw-json-parse]`,
    ])
  })

  it('holds at the baseline, fails on growth, and --write-pending only lowers', async () => {
    const root = fixture()
    setBaseline(root, { [PROVE_REL]: 2 })
    assert.equal((await run(root)).status, 0)

    setBaseline(root, { [PROVE_REL]: 1 })
    const grown = await run(root)
    assert.equal(grown.status, 1)
    assert.match(grown.report.errors.join('\n'), /raw JSON\.parse references grew 1 -> 2/)

    setBaseline(root, { [PROVE_REL]: 3 })
    const shrunk = await run(root)
    assert.equal(shrunk.status, 1)
    assert.match(shrunk.report.errors.join('\n'), /shrank 3 -> 2; ratchet it/)
    assert.equal((await run(root, '--write-pending')).status, 0)
    const written = JSON.parse(readFileSync(join(root, JSON_PARSE_PENDING_FILE), 'utf8')) as {
      pending: Record<string, number>
    }
    assert.deepEqual(written.pending, { [PROVE_REL]: 2 })
  })
})
