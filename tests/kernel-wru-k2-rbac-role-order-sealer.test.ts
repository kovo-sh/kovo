// @kernel
/**
 * WRU-K2 wire role-order sealer (`kernel/causal/adapters/rbac-role-order-sealer.ts`): a silent capability lattice never
 * lets the role-name ladder order two personas the wire shows as equal-tier peers on the probe's operation.
 *
 * The rejecting pin `r305-c114-rbac-ladder-member-vs-editor-equal-peer-silent-lattice-fp` runs through the live
 * `tests/kernel-parity-pin.test.ts` harness (the prefix module `scripts/add-parity-pin.mts` builds), so the verdict here
 * is the C0 pin test's own. Each mutation removes exactly one element of the `equal_tier_peer` witness and must CONFIRM
 * again, which proves the witness (not an incidental fixture gap) is what rejects:
 *   - the peer's third-object denial dropped (absent evidence never implies a peer);
 *   - the peer's own-object write served through another handler (one operation is required);
 *   - a foreign write landing inside the witness span (a state change between the arms orders nothing).
 *
 * WRU-K2b (`sealWireRoleOrderDominance`): over a silent lattice, a holder's sealed global / scoped capability dominance
 * orders two opaque roles (positive polarity), pinned by two confirming `wru-k2b-*-tp` cases whose separating pair is
 * decisive (dropping it rejects as `uncalibrated_opaque_capability`). The two rejecting `wru-k2b-*-fp` clean twins
 * (an owner-only separation on the superior's own object; a post-probe separation) confirm again once their one
 * guarded element is moved, so each guard (not an incidental gap) is what rejects. A separating request whose object
 * reads `unbound` (minted off-transcript: the superior's own document, or the global TP's third-party one) never orders
 * (R3-05 fc7a97fdedf5), nor does one a write touches between its mint and the separating pair (a per-object grant to
 * the superior separates by grant, never by role; moving that grant past the probe confirms again). Direct sealer calls pin the
 * reverse-dominance and equal-tier refutations and a silent lattice under every pin.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildHarnessModule } from '../scripts/add-parity-pin.mts'
import type { TeardownHost } from '../src/server/core/fx/run-scope.ts'
import { sealWireRoleOrderDominance } from '../src/server/kernel/causal/adapters/rbac-role-order-sealer.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { buildCapabilityLattice } from '../src/server/kernel/support/capability-lattice.ts'
import { latticeRoleOrder } from '../src/server/kernel/support/lattice-role-order.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_TEST = join(REPO, 'tests', 'kernel-parity-pin.test.ts')
const DRIVER_MARK = '// ---- add-parity-pin driver ----'
const CASE = 'r305-c114-rbac-ladder-member-vs-editor-equal-peer-silent-lattice-fp'

interface Exchange {
  id: string
  pathAndQuery: string
  method: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
  responseHeaders: Record<string, string>
  [k: string]: unknown
}
interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusCase {
  id: string
  exchanges: Exchange[]
  personas: Persona[]
  [k: string]: unknown
}
interface Verdict {
  id: string
  confirmed: boolean
  signature: string
  reason: string
}

const readJson = <T>(rel: string): T => JSON.parse(readFileSync(join(REPO, rel), 'utf8')) as T
const corpus = (id: string): CorpusCase => readJson<CorpusCase>(`tests/parity/corpus/${id}.json`)
const pin = (): CorpusCase => corpus(CASE)

function variant(
  id: string,
  edit: (exchanges: Exchange[]) => Exchange[],
  base: CorpusCase = pin(),
): CorpusCase {
  const c = structuredClone(base)
  return { ...c, id, exchanges: edit(c.exchanges) }
}

const K2B = {
  scoped: 'wru-k2b-rbac-scoped-dominance-opaque-roles-tp',
  global: 'wru-k2b-rbac-global-dominance-opaque-roles-tp',
  owned: 'wru-k2b-rbac-dominance-superior-owned-object-fp',
  postProbe: 'wru-k2b-rbac-dominance-post-probe-separation-fp',
  unminted: 'wru-k2b-rbac-dominance-unminted-superior-object-fc7a97fdedf5-fp',
  granted: 'r305-wru-k2b-dominance-per-object-grant-before-separation-fp',
} as const
const POLARITY = 'first-sight-create-veto-polarity-c3cf409102a7'
const without =
  (...ids: string[]) =>
  (xs: Exchange[]) =>
    xs.filter(e => !ids.includes(e.id))

function k2bVariants(): CorpusCase[] {
  return [
    ...Object.values(K2B).map(corpus),
    variant('k2b~scoped-no-separation', without('steward_full'), corpus(K2B.scoped)),
    variant('k2b~global-no-separation', without('steward_full'), corpus(K2B.global)),
    variant('k2b~global-separation-unminted', without('founder_doc2'), corpus(K2B.global)),
    variant(
      'k2b~owned-minted-by-third-persona',
      xs => xs.map(e => (e.id === 'steward_doc' ? { ...e, persona: 'founder_a' } : e)),
      corpus(K2B.owned),
    ),
    variant(
      'k2b~post-probe-separation-moved-before',
      xs => {
        const sep = xs.filter(e => e.id === 'curator_full' || e.id === 'steward_full')
        const rest = without('curator_full', 'steward_full')(xs)
        const at = rest.findIndex(e => e.id === 'priv')
        return [...rest.slice(0, at), ...sep, ...rest.slice(at)]
      },
      corpus(K2B.postProbe),
    ),
    variant(
      'k2b~grant-moved-after-probe',
      xs => {
        const grant = xs.filter(e => e.id === 'founder_grant')
        const rest = without('founder_grant')(xs)
        const at = rest.findIndex(e => e.id === 'prb') + 1
        return [...rest.slice(0, at), ...grant, ...rest.slice(at)]
      },
      corpus(K2B.granted),
    ),
    variant(
      'k2b~global-steward-denied-curator-request',
      xs => [
        ...xs.slice(0, 1),
        {
          ...xs.find(e => e.id === 'curator_summary')!,
          id: 'curator_drafts',
          pathAndQuery: '/api/audit?view=drafts',
        },
        {
          ...xs.find(e => e.id === 'curator_full')!,
          id: 'steward_drafts',
          persona: 'steward_a',
          pathAndQuery: '/api/audit?view=drafts',
        },
        ...xs.slice(1),
      ],
      corpus(K2B.global),
    ),
  ]
}

const ORIGIN = 'http://127.0.0.1:4410'
/** The corpus case as the RBAC oracle's fact graph (the parity harness's own exchange shape, seq = host order). */
function factsOf(c: CorpusCase): readonly FactExchange[] {
  const exchanges = c.exchanges.map((ex, i) => {
    const p = c.personas.find(x => x.handle === ex.persona)
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      query: Object.fromEntries(new URLSearchParams(ex.pathAndQuery.split('?')[1] ?? '')),
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(ex.requestHeaders ?? {}),
      },
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      ...(ex.body === '' ? {} : { responseJson: JSON.parse(ex.body) as unknown }),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  return buildOracleFactGraph(exchanges).exchanges
}
/** The sealed wire order and the pre-probe lattice order of `probeId`'s actor against `role`'s holders. */
function orderOf(c: CorpusCase, probeId: string, role: string) {
  const facts = factsOf(c)
  const probe = facts.find(f => f.exchangeId.split('#')[0] === probeId)
  assert.ok(probe, `${c.id}: probe ${probeId}`)
  const holders = facts.flatMap(f =>
    f.role === role && f.canonicalActor ? [f.canonicalActor] : [],
  )
  const lattice = buildCapabilityLattice(facts.slice(0, facts.indexOf(probe)))
  const actor = probe.canonicalActor ?? ''
  return {
    wire: sealWireRoleOrderDominance(facts, probe, holders),
    lattice: latticeRoleOrder(lattice, probe.tenant ?? '', actor, holders).kind,
  }
}

function variants(): CorpusCase[] {
  const at = (xs: Exchange[], id: string): number => {
    const i = xs.findIndex(e => e.id === id)
    assert.ok(i >= 0, `${CASE}: exchange ${id}`)
    return i
  }
  return [
    pin(),
    variant('c114~no-peer-third-denial', xs => xs.filter(e => e.id !== 'editor_third')),
    variant('c114~peer-own-other-handler', xs =>
      xs.map(e => (e.id === 'editor_own' ? { ...e, pathAndQuery: '/api/files/doc_e1' } : e)),
    ),
    variant('c114~write-inside-witness-span', xs => {
      const out = [...xs]
      const mint = structuredClone(xs[at(xs, 'owner_doc')]!)
      const intruder = { ...mint, id: 'owner_intrude', body: '{"id":"doc_o2","title":"Other"}' }
      out.splice(at(xs, 'editor_third'), 0, intruder)
      return out
    }),
  ]
}

/** One spawn of the live kernel-parity-pin harness prefix over every variant (one kernel load). */
async function judgeAll(
  t: TeardownHost,
  cases: readonly CorpusCase[],
): Promise<Map<string, Verdict>> {
  const harness = buildHarnessModule(readFileSync(PIN_TEST, 'utf8'), PIN_TEST)
  const cut = harness.indexOf(DRIVER_MARK)
  assert.ok(cut > 0, 'add-parity-pin harness driver marker')
  const dir = mkdtempSync(join(tmpdir(), 'wru-k2-role-order-'))
  t.defer(() => rmSync(dir, { recursive: true, force: true }))
  const modPath = join(dir, 'harness.mts')
  const casesPath = join(dir, 'cases.json')
  writeFileSync(
    modPath,
    `${harness.slice(0, cut)}
const kovoCases = JSON.parse(readFileSync(process.argv[2]!, 'utf8')) as Case[]
process.stdout.write(\`\${JSON.stringify(kovoCases.map(c => ({ id: c.id, ...caseVerdict(c) })))}\\n\`)
`,
  )
  writeFileSync(casesPath, JSON.stringify(cases))
  const { child } = spawnDisposable(t, process.execPath, [modPath, casesPath], {
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => (stdout += chunk.toString()))
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const code = await new Promise<number | null>(done => child.once('close', c => done(c)))
  assert.equal(code, 0, `kernel harness exited ${String(code)}: ${stderr.slice(0, 2000)}`)
  const verdicts = JSON.parse(stdout.trim().split('\n').pop()!) as Verdict[]
  return new Map(verdicts.map(v => [v.id, v]))
}

const SUITE_TEARDOWN: TeardownHost = { defer: fn => after(fn) }

describe('WRU-K2 wire role-order sealer: equal-tier peer veto over a silent lattice', () => {
  let verdicts: Map<string, Verdict>
  const verdict = (id: string): Verdict => {
    const v = verdicts.get(id)
    assert.ok(v, `no harness verdict for ${id}`)
    return v
  }

  before(async () => {
    verdicts = await judgeAll(SUITE_TEARDOWN, variants())
  })

  it('the c114 pin rejects on the role order, with its pinned signature', () => {
    const v = verdict(CASE)
    assert.equal(v.confirmed, false, v.reason)
    const pinned = readJson<{ signature: string }>(`tests/parity/pin-signatures/${CASE}.json`)
    assert.equal(v.signature, pinned.signature)
    assert.equal(v.signature, 'intra_tenant_rbac_bfla/actor_role_not_below_required')
  })

  for (const id of [
    'c114~no-peer-third-denial',
    'c114~peer-own-other-handler',
    'c114~write-inside-witness-span',
  ]) {
    // WRU-K4c: no role-name ladder backs the order any more, so a broken witness leaves the pair order-silent: the
    // mutant rejects as an uncalibrated premise gap, never as the veto's `actor_role_not_below_required`.
    it(`${id}: without a whole equal-tier witness the order stays silent (the veto is what refutes)`, () => {
      const v = verdict(id)
      assert.equal(v.confirmed, false, `${id}: ${v.signature} ${v.reason}`)
      assert.equal(v.signature, 'intra_tenant_rbac_bfla/uncalibrated_opaque_capability', v.reason)
    })
  }
})

describe('WRU-K2b wire role-order dominance: global / scoped witnesses order opaque roles over a silent lattice', () => {
  let verdicts: Map<string, Verdict>
  const verdict = (id: string): Verdict => {
    const v = verdicts.get(id)
    assert.ok(v, `no harness verdict for ${id}`)
    return v
  }
  const OPAQUE_UNORDERED = 'intra_tenant_rbac_bfla/uncalibrated_opaque_capability'

  before(async () => {
    verdicts = await judgeAll(SUITE_TEARDOWN, k2bVariants())
  })

  for (const id of [K2B.scoped, K2B.global])
    it(`${id}: the sealed dominance witness confirms over a silent lattice`, () => {
      const v = verdict(id)
      assert.equal(v.confirmed, true, `${v.signature} ${v.reason}`)
      assert.deepEqual(orderOf(corpus(id), 'prb', 'steward'), {
        wire: 'dominated',
        lattice: 'silent',
      })
    })

  for (const id of ['k2b~scoped-no-separation', 'k2b~global-no-separation'])
    it(`${id}: without the separating pair the opaque roles stay unordered (the witness is decisive)`, () => {
      const v = verdict(id)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.signature, OPAQUE_UNORDERED)
    })

  for (const id of [K2B.owned, K2B.postProbe, K2B.unminted, K2B.granted])
    it(`${id}: the clean twin rejects with its pinned signature and a silent wire order`, () => {
      const v = verdict(id)
      assert.equal(v.confirmed, false, v.reason)
      const pinned = readJson<{ signature: string }>(`tests/parity/pin-signatures/${id}.json`)
      assert.equal(v.signature, pinned.signature)
      assert.equal(v.signature, OPAQUE_UNORDERED)
      assert.deepEqual(orderOf(corpus(id), 'prb', 'steward'), { wire: 'silent', lattice: 'silent' })
    })

  // R3-05 fc7a97fdedf5: an `unbound` separating request (here the TP's third-party document minted off-transcript)
  // never proves the request object-free, so positive polarity fails closed on it.
  it('k2b~global-separation-unminted: an unminted separating object never orders the pair', () => {
    const c = k2bVariants().find(x => x.id === 'k2b~global-separation-unminted')!
    assert.deepEqual(orderOf(c, 'prb', 'steward'), { wire: 'silent', lattice: 'silent' })
    const v = verdict(c.id)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.signature, OPAQUE_UNORDERED)
  })

  for (const id of [
    'k2b~owned-minted-by-third-persona',
    'k2b~post-probe-separation-moved-before',
    'k2b~grant-moved-after-probe',
  ])
    it(`${id}: moving the one guarded element confirms again (the guard is what rejects)`, () => {
      const v = verdict(id)
      assert.equal(v.confirmed, true, `${v.signature} ${v.reason}`)
    })

  it('a holder denied a request the actor was served is a horizontal split, never a dominance', () => {
    const c = k2bVariants().find(x => x.id === 'k2b~global-steward-denied-curator-request')!
    assert.notEqual(orderOf(c, 'prb', 'steward').wire, 'dominated')
    assert.equal(verdict(c.id).confirmed, false, verdict(c.id).reason)
  })

  it('the superior as actor refutes: its own dominance over the holder is reverse polarity', () => {
    assert.equal(orderOf(corpus(K2B.global), 'priv', 'curator').wire, 'refuted')
    assert.equal(orderOf(corpus(K2B.scoped), 'priv', 'curator').wire, 'refuted')
  })

  it('an equal-tier peer on the probe operation refutes, and an anonymous probe stays silent', () => {
    assert.equal(orderOf(pin(), 'prb', 'editor').wire, 'refuted')
    assert.equal(orderOf(corpus(K2B.global), 'anon', 'steward').wire, 'silent')
  })

  // P0 cd1eefc7b2: a create the strict reading does not credit still feeds the peer veto, and never a dominance.
  it('peers whose own creates answered an auth-sink redirect refute; without the peer denial the order stands', () => {
    assert.equal(orderOf(corpus(`${POLARITY}-fp`), 'prb', 'steward').wire, 'refuted')
    assert.equal(orderOf(corpus(`${POLARITY}-tp`), 'prb', 'steward').wire, 'dominated')
  })

  it('a separating object only an uncredited create minted never orders the pair', () => {
    const c = variant(
      'c3cf~separating-object-uncredited',
      xs => {
        const answer = xs.find(e => e.id === 'curator_doc')!
        const location = '/sso/docs/doc_f1'
        return xs.map(e =>
          e.id === 'founder_doc'
            ? { ...answer, id: e.id, persona: e.persona, responseHeaders: { location } }
            : e,
        )
      },
      corpus(`${POLARITY}-tp`),
    )
    assert.equal(orderOf(c, 'prb', 'steward').wire, 'silent')
  })
})
