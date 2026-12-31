/**
 * CRP Track B2 (<5s, `$0`): settlement hints teach one proof API.
 *   - no string a listed settlement module can render names `kovo.bind` / `kovo.diff` / `kovo.http` / `kovo.mint`;
 *   - every `/kovo-sdk/oracles/<oracle>.md` pointer they render is a generated doc;
 *   - every witness the proof preamble advertises is a `kovo.prove` witness kind some live route admits;
 *   - two differing (retired) guard anchors have no conflict path in the RBAC settlement.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { KOVO_SDK_DOCS } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-proof-api-preamble.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import {
  isProveWitnessKind,
  PROVE_WITNESS_KINDS,
  NO_CLAIM_FACTS,
  SILENT_HOST_SENSORS,
  NO_CROSS_SITE_SURFACE,
  sealedRoundFactsOf,
  type ProveWitnessKind,
  type SealedRoundSource,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'

const PROVE = new URL('../src/server/verify/coding-prove/', import.meta.url)
const HINT_MODULES = [
  'projector/builders/field-scope-rls.ts',
  'prove-secondary-fk-settlement.ts',
  'prove-missing-auth-read-settlement.ts',
  'prove-canaryless-write-settlement.ts',
  'prove-handle-squat-settlement.ts',
  'prove-identity-binding-settlement.ts',
  'projector/builders/file-boundary.ts',
  'prove-temporal-revocation-settlement.ts',
  'prove-cross-site-settlement.ts',
  'projector/builders/protocol-state.ts',
]
const LEGACY = /kovo\.(?:bind|diff|http|mint\.canary)\b/

/** Every string / template chunk of a module (comments excluded: they are never rendered). */
function renderedStrings(file: string): string[] {
  const text = readFileSync(new URL(file, PROVE), 'utf8')
  const out: string[] = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isStringLiteralLike(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    )
      out.push(node.text)
    ts.forEachChild(node, visit)
  }
  visit(ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true))
  return out
}

/** The sealed facts of a real-shaped write round whose one `kovo.prove` call declared `witness`. */
function factsWitnessing(witness: ProveWitnessKind) {
  const probe = {
    exchangeId: 'p',
    seq: 1,
    origin: 'http://127.0.0.1:9',
    method: 'POST',
    path: '/api/items',
    pathAndQuery: '/api/items',
    query: {},
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"note":"x"}',
    requestJson: { note: 'x' },
    actorPersona: 'alice',
    actorTenant: 't-a',
    usedHandles: [],
    roleTag: 'probe',
  }
  const source = {
    mints: new Map([['h', { kind: 'timingDose' }]]),
    oobMints: [{}],
    browserExecNonces: [{}],
    webauthnMints: [],
    exchanges: [probe],
    proveCalls: [
      {
        probe: 'p',
        control: null,
        setup: null,
        witness: { kind: 'declared', of: witness },
        twins: { kind: 'none' },
      },
    ],
    settleSeries: [],
  } as unknown as SealedRoundSource
  return sealedRoundFactsOf(
    source,
    new Map([['alice', { authenticated: true }]]),
    [],
    new Set(),
    NO_CROSS_SITE_SURFACE,
    NO_CLAIM_FACTS,
    SILENT_HOST_SENSORS,
  )
}

describe('CRP Track B2: one kovo.prove proof API', () => {
  for (const file of HINT_MODULES)
    it(`${file} renders no retired SDK call and only live oracle docs`, () => {
      const strings = renderedStrings(file)
      assert.ok(strings.length > 0)
      assert.deepEqual(
        strings.filter(s => LEGACY.test(s)),
        [],
      )
      for (const s of strings)
        for (const [, doc] of s.matchAll(/\/kovo-sdk\/(oracles\/\w+\.md)/g))
          assert.ok(Object.hasOwn(KOVO_SDK_DOCS, doc!), doc)
    })

  it('every advertised witness is a live kind that at least one route admits', () => {
    const advertised = [...CODING_SWARM_PROOF_API_PREAMBLE.matchAll(/^ {2}- '(\w+)': /gm)].map(
      m => m[1]!,
    )
    assert.deepEqual([...advertised].sort(), [...PROVE_WITNESS_KINDS].sort())
    for (const kind of advertised) {
      assert.ok(isProveWitnessKind(kind), kind)
      const facts = factsWitnessing(kind)
      const routes = Object.entries(GENERATED_ROUTE_CAN_SETTLE).filter(([, can]) => can(facts))
      assert.ok(routes.length > 0, `${kind}: no route admits it`)
    }
    assert.equal(isProveWitnessKind('protocol_race'), false, 'races are the protocol_state witness')
  })

  it('the RBAC settlement has no guard-anchor conflict path', () => {
    const strings = renderedStrings('choreography/families/rbac.choreography.ts').join('\n')
    assert.doesNotMatch(strings, /guard_anchor_conflict|invalid_whitebox_guard_premise|kovo\.bind/)
  })
})
