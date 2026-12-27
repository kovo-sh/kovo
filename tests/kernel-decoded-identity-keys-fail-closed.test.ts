// @kernel
/**
 * QA d3b9c4fcf (FIX-QA-D3B9C4FCF-DECODED-IDENTITY-KEYS): kernel identity keys read the lossless decoded planes, so a
 * repeated query key (also percent-encoded) or a repeated JSON body key never folds onto another request.
 *   - bh-proof-d3b9c4fcf-5: a tenancy_canary denial control whose query repeats the selector key (last-wins reading =
 *     the probe's query, first-wins reading = another view) never binds as the probe's denied control; the corpus
 *     `c21Pins` replay rejects, its single-reading clean twin confirms;
 *   - bh-proof-d3b9c4fcf-8: capability-lattice `exactKey` no longer sorts raw query pairs nor reads the last-wins
 *     `requestJson`: two requests that differ only past a repeated key share no witness cell; byte-identical twins do;
 *   - firewall rule 10 (`sorted-query-pairs`) catches sorted raw search-param pairs through the real script, with its
 *     own shrink-only section that `--write-pending` lowers without touching the rule-9 baseline.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  exactKey,
  type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'
import { main } from '../scripts/check-lossless-binding-firewall.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-qa-d3b9c4fcf-dup-query-identity-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }
const pin = (side: 'tp' | 'fp'): Pin => CORPUS.c21Pins.find(p => p.side === side)!
/** The pin input with the anon and third-tenant controls re-addressed to `query`. */
const controlsAt = (query: string): TenancyCanaryInput => {
  const i = pin('fp').input
  const at = <T extends { readonly path?: string }>(x: T): T => ({
    ...x,
    path: `${x.path!.split('?')[0]}${query}`,
  })
  return {
    ...i,
    anonExchanges: i.anonExchanges!.map(at),
    controlExchanges: i.controlExchanges!.map(at),
  }
}

describe('bh-proof-d3b9c4fcf-5: tenancy_canary denial control under a repeated query key', () => {
  it('corpus pin: the repeated-key control rejects, its single-reading clean twin confirms (now an open policy, Tier 2)', () => {
    assert.equal(CORPUS.side, 'fp')
    for (const p of CORPUS.c21Pins) {
      const v = judgeRecordedTenancy(p.input)
      if (p.side === 'tp') {
        assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
        
      } else {
        assert.equal(v.confirmed, false, `${p.id} confirmed`)
        assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.reason}`)
      }
    }
  })

  it('a percent-encoded repeat and a malformed escape fail closed; a byte-identical query still binds (now an open policy, Tier 2)', () => {
    for (const q of ['?view=private&%76iew=full', '?%76iew=private&view=full']) {
      const v = judgeRecordedTenancy(controlsAt(q))
      assert.equal(v.confirmed, false, `${q} confirmed`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${q}: ${v.reason}`)
    }
    assert.equal(
      judgeRecordedTenancy(controlsAt('?view=full&view=%ZZ')).confirmed,
      false,
      'malformed escape',
    )
    const probeQ = pin('fp').input.probeExchange.path!.slice(
      pin('fp').input.probeExchange.path!.indexOf('?'),
    )
    const twin = judgeRecordedTenancy(controlsAt(probeQ))
    assert.equal(twin.rejectedBy, 'effect_policy_open', `${twin.rejectedBy} ${twin.reason}`)
  })
})

describe('bh-proof-d3b9c4fcf-8: capability-lattice exactKey reads the decoded planes', () => {
  const ORIGIN = 'https://app.example.test'
  const T = 'tenant-a'
  const OK = { report: { id: 'r7', rows: 12 } }
  let seq = 0
  const ex = (
    actor: string,
    method: string,
    path: string,
    status: number,
    body?: string,
  ): RawFactExchangeInput => {
    seq += 1
    return {
      exchangeId: `ex-${seq}`,
      seq,
      origin: ORIGIN,
      method,
      pathAndQuery: path,
      actorPersona: actor,
      tenant: T,
      status,
      responseJson: status === 200 ? OK : { error: 'forbidden' },
      requestHeaders: {
        authorization: `Bearer tok-${actor}`,
        ...(body ? { 'content-type': 'application/json' } : {}),
      },
      ...(body ? { requestBody: body } : {}),
    }
  }
  const facts = (raws: readonly RawFactExchangeInput[]): readonly CapabilityFact[] =>
    buildEvidenceFactGraph({ exchanges: raws }).exchanges
  const dominates = (raws: readonly RawFactExchangeInput[]): boolean =>
    assessCapabilityDominance(buildCapabilityLattice(facts(raws)), T, 'r_low', 'r_high')

  it('repeated query keys in another order share no witness cell; the byte-identical twin does', () => {
    const P = '/api/reports/r7/export'
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?fmt=pdf&fmt=csv`, 403),
        ex('r_high', 'GET', `${P}?fmt=csv&fmt=pdf`, 200),
      ]),
      false,
      'sorted raw pairs folded two first-wins readings into one witness',
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?fmt=pdf&%66mt=csv`, 403),
        ex('r_high', 'GET', `${P}?fmt=csv&fmt=pdf`, 200),
      ]),
      false,
      'a percent-encoded repeat folds the same way',
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?fmt=pdf&fmt=csv`, 403),
        ex('r_high', 'GET', `${P}?fmt=pdf&fmt=csv`, 200),
      ]),
      true,
      'byte-identical repeated-key requests are one request',
    )
    assert.equal(
      dominates([
        ex('r_low', 'GET', `${P}?b=2&a=1`, 403),
        ex('r_high', 'GET', `${P}?a=1&b=2`, 200),
      ]),
      true,
      'unique decoded keys commute',
    )
  })

  it('repeated JSON body keys never fold last-wins; identical wire bodies and reordered unique keys still pair', () => {
    const P = '/api/reports/r7/share'
    const post = (actor: string, status: number, body: string) => ex(actor, 'POST', P, status, body)
    assert.equal(
      dominates([
        post('r_low', 403, '{"scope":"org","scope":"self"}'),
        post('r_high', 200, '{"scope":"team","scope":"self"}'),
      ]),
      false,
      'the last-wins requestJson folded two different first-wins bodies into one witness',
    )
    assert.equal(
      dominates([
        post('r_low', 403, '{"scope":"org","scope":"self"}'),
        post('r_high', 200, '{"scope":"org","scope":"self"}'),
      ]),
      true,
    )
    assert.equal(
      dominates([
        post('r_low', 403, '{"scope":"self","n":1}'),
        post('r_high', 200, '{"n":1,"scope":"self"}'),
      ]),
      true,
    )
    const [a, b] = facts([
      post('r_low', 403, '{"n":9007199254740993}'),
      post('r_high', 200, '{"n":9007199254740992}'),
    ])
    assert.notEqual(exactKey(a!), exactKey(b!), 'numerals a double cannot carry compare byte-exact')
  })
})

describe('firewall rule 10: sorted raw query pairs (in-process main)', () => {
  const PENDING = 'scripts/lossless-binding-firewall-pending.json'
  const KERNEL_REL = 'src/server/kernel/support/fixture-identity.ts'
  const roots: string[] = []
  after(() => {
    for (const root of roots) rmSync(root, { recursive: true, force: true })
  })
  const fixture = (source: string): string => {
    const root = mkdtempSync(join(tmpdir(), 'llb-sorted-query-'))
    roots.push(root)
    const write = (rel: string, text: string): void => {
      mkdirSync(join(root, dirname(rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [] }))
    write(
      'scripts/lossless-binding-pending.json',
      JSON.stringify({ version: 1, description: 'fixture', pending: {} }),
    )
    write(KERNEL_REL, source)
    return root
  }
  const run = async (root: string, ...args: string[]) => {
    const r = await runCliInProcess(main, ['--json', '--root', root, ...args])
    const report = JSON.parse(r.stdout) as {
      errors: string[]
      findings: unknown[]
      sortedQueryPairs: { line: number; rule: string }[]
    }
    return { status: r.status, report }
  }
  const SORTS = [
    'const q = (raw: string) => [...new URLSearchParams(raw).entries()].map(([k, v]) => k + v).sort()', // 1
    'const u = (url: URL) => Array.from(url.searchParams).toSorted()', // 2
    "const p = new URLSearchParams('a=1')", // 3
    'p.sort()', // 4
    "const keyed = [...new URLSearchParams('a=1')]", // 5
    "export const k = keyed['sort']()", // 6
    "export const fine = [...new Map([['a', '1']]).entries()].sort()", // 7: no search params
    '',
  ].join('\n')

  it('catches spread, Array.from, URLSearchParams#sort and const-aliased sorts; other sorts stay clean', async () => {
    const { status, report } = await run(fixture(SORTS))
    assert.equal(status, 1)
    assert.deepEqual(
      report.sortedQueryPairs.map(f => f.line),
      [1, 2, 4, 6],
    )
    assert.deepEqual(report.findings, [], 'rule 10 rides its own section, apart from rules 1-8')
    assert.deepEqual(report.errors, [
      `${KERNEL_REL}: 4 sorted raw query pair identity key(s) in a file outside the ratchet ` +
        '[1:sorted-query-pairs, 2:sorted-query-pairs, 4:sorted-query-pairs, 6:sorted-query-pairs]',
    ])
  })

  it('holds at its section, fails on growth, and --write-pending lowers it while keeping the rule-9 baseline', async () => {
    const root = fixture(SORTS)
    const rule9 = { version: 1, description: 'rule 9 fixture', pending: {} }
    const setSection = (n: number): void =>
      writeFileSync(
        join(root, PENDING),
        JSON.stringify({
          ...rule9,
          sortedQueryPairs: { description: 'fixture', pending: { [KERNEL_REL]: n } },
        }),
      )
    setSection(4)
    assert.equal((await run(root)).status, 0)
    setSection(3)
    assert.match((await run(root)).report.errors.join('\n'), /sorted raw query pairs grew 3 -> 4/)
    setSection(5)
    const shrunk = await run(root)
    assert.equal(shrunk.status, 1)
    assert.match(
      shrunk.report.errors.join('\n'),
      /#sortedQueryPairs: '.*' shrank 5 -> 4; ratchet it/,
    )
    assert.equal((await run(root, '--write-pending')).status, 0)
    const written = JSON.parse(readFileSync(join(root, PENDING), 'utf8')) as Record<string, unknown>
    assert.deepEqual(written.sortedQueryPairs, {
      description: 'fixture',
      pending: { [KERNEL_REL]: 4 },
    })
    assert.equal(
      written.description,
      'rule 9 fixture',
      'the rule-9 baseline survives a section write',
    )
  })
})
