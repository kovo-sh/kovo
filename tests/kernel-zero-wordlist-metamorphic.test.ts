/**
 * C59-W3-K4B (@kernel, worker-gate, <2s / $0): zero-wordlist AST firewall + metamorphic invariance for the C59 kernel.
 *
 * Firewall (TypeScript AST, comments never count):
 *  - PURE c59 kernel files (`self-role-grant.ts`, `resource-scoped-rbac.ts`, `scoped-capability-lattice.ts`,
 *    `scoped-persona-rank.ts`): zero `RegExp` literals / constructors, zero `ROLE_RANK` / `CANONICAL_RANK` reads, zero
 *    role-vocabulary string literals or role-keyed tables, zero string-literal comparisons against a role-shaped read.
 *  - c59 premise producers + settlements: zero rank-table reads and zero role-set checks (wire codecs keep regex).
 *  - Transitive value-import closure of every root above: the files reading a quarantined rank table are a frozen
 *    ratchet (shrink-only), and so is the repo-wide importer set of the legacy `ROLE_RANK` exports.
 * Metamorphic: 20 seeded opaque renamings (actors, roles, path segments, JSON keys, ids) x 4 structural self-grant
 * permutations (path-segment role token, integer bitmask, role array, separate membership resource) keep 100% TP on the
 * `self_role_grant` oracle and 0.0% FP on structurally ablated clean twins.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { canonicalLiveShimGroup, loadLiveShimPooling } from '../scripts/lib/path-aliases.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import { mulberry32 } from './kernel-prop/generators.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const rel = (abs: string): string => relative(ROOT, abs).split('\\').join('/')
/**
 * Conserved live-shim mass: a validated `liveShimUntil` split (`scripts/path-moves.json` + `path-moves.d/`, e.g.
 * `oracle-invariants.ts` -> `kernel/invariants/oracle-invariants-*.ts`) is ONE ratchet entry keyed by its `from`, so a
 * verbatim split neither adds readers/importers nor drops its quarantine entry; a file outside every split is its own.
 */
const LIVE_SHIMS = loadLiveShimPooling(ROOT)
const pooledFiles = (files: readonly string[]): string[] =>
  [...new Set(files.map(f => canonicalLiveShimGroup(f, LIVE_SHIMS)))].sort()

/** Pure c59 kernel oracles + their scoped rank port: the strictest tier. */
const PURE_C59 = [
  'src/server/kernel/oracles/self-role-grant.ts',
  'src/server/kernel/oracles/resource-scoped-rbac.ts',
  'src/server/kernel/support/scoped-capability-lattice.ts',
  'src/server/core/auth/scoped-persona-rank.ts',
] as const
/** c59 premise producers and settlements (host side; wire codecs may still carry regex). */
const C59_PRODUCERS = [
  'src/server/verify/coding-prove/prove-field-restriction-premises.ts',
  'src/server/verify/inline/live-resource-scoped-witnesses.ts',
  'src/server/verify/coding-prove/prove-self-grant-settlement.ts',
  'src/server/verify/coding-prove/prove-resource-rbac-settlement.ts',
] as const
const RANK_TABLES = new Set(['ROLE_RANK', 'CANONICAL_RANK'])
/**
 * Quarantined legacy rank-table readers inside the c59 closure. Shrink-only: delete an entry when its file stops
 * reading a rank table; a NEW reader in the closure fails this test.
 */
const QUARANTINED_RANK_READERS_IN_CLOSURE = [
  'src/server/composite-terminal.ts',
  'src/server/core/auth/persona-rank.ts',
  'src/server/kernel/oracles/intra-tenant-rbac-helpers.ts',
  'src/server/kernel/support/rbac-role-rank.ts', // C111: ROLE_RANK relocated verbatim from intra-tenant-rbac-helpers
  'src/server/oracle-invariants.ts',
  'src/server/v8-oracle-families.ts',
  'src/server/v8-oracle-hydrate.ts',
]
/** Repo-wide importers of a legacy `ROLE_RANK` export (shrink-only importer ratchet). */
const ROLE_RANK_IMPORTERS = [
  'src/server/composite-terminal.ts',
  'src/server/discovery/audit/sibling-role-attestation.ts',
  'src/server/v8-oracle-families.ts',
  'src/server/v8-oracle-hydrate.ts',
  'src/server/verify/replay/composite-grant-helpers.ts',
]
/** Detector vocabulary (test-only): role words a structural kernel must never name. */
const ROLE_VOCAB = new Set(
  (
    'owner admin administrator superadmin super_admin superuser root member members viewer editor guest manager ' +
    'moderator maintainer developer reporter staff collaborator contributor billing_admin org_admin'
  ).split(' '),
)
/** Role-shaped read names (test-only): a string-literal comparison against one of these is a role-set check. */
const ROLE_READ_RE = /(^|_)(role|roles|rank|tier|persona|privilege|permission)s?$/i

// ---------------------------------------------------------------------------------------------- AST firewall core
interface Hit {
  readonly file: string
  readonly line: number
  readonly what: string
}
const sourceCache = new Map<string, ts.SourceFile>()
function parse(abs: string): ts.SourceFile {
  let sf = sourceCache.get(abs)
  if (!sf) {
    sf = ts.createSourceFile(abs, readFileSync(abs, 'utf8'), ts.ScriptTarget.Latest, true)
    sourceCache.set(abs, sf)
  }
  return sf
}
const terminalName = (e: ts.Expression): string | null =>
  ts.isIdentifier(e)
    ? e.text
    : ts.isPropertyAccessExpression(e)
      ? e.name.text
      : ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression)
        ? e.argumentExpression.text
        : null
const isRoleWord = (s: string): boolean => ROLE_VOCAB.has(s.trim().toLowerCase())
const EQ_OPS = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])

/** Banned constructs of `sf` at the given tier (`pure` adds the regex and role-literal bans). */
function scan(
  sf: ts.SourceFile,
  tier: 'pure' | 'producer' | 'closure',
  file = rel(sf.fileName),
): Hit[] {
  const hits: Hit[] = []
  // Literals the file itself declares as TS literal types are closed, host-attested ADT discriminants, not free-text
  // role matching (e.g. `privilege: 'low_priv'`); role-vocabulary words are never exempt.
  const declared = new Set<string>()
  const collect = (n: ts.Node): void => {
    if (ts.isLiteralTypeNode(n) && ts.isStringLiteral(n.literal)) declared.add(n.literal.text)
    ts.forEachChild(n, collect)
  }
  collect(sf)
  const hit = (n: ts.Node, what: string): void => {
    hits.push({ file, line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1, what })
  }
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && RANK_TABLES.has(n.text)) hit(n, `rank table ${n.text}`)
    if (tier !== 'closure') {
      if (ts.isBinaryExpression(n) && EQ_OPS.has(n.operatorToken.kind)) {
        for (const [lit, other] of [
          [n.left, n.right],
          [n.right, n.left],
        ] as const) {
          if (!ts.isStringLiteralLike(lit)) continue
          const name = terminalName(other)
          if (
            isRoleWord(lit.text) ||
            (name !== null && ROLE_READ_RE.test(name) && !declared.has(lit.text))
          )
            hit(n, `role-set check against '${lit.text}'`)
        }
      }
      if (
        ts.isCaseClause(n) &&
        ts.isStringLiteralLike(n.expression) &&
        isRoleWord(n.expression.text)
      )
        hit(n, `role case '${n.expression.text}'`)
    }
    if (tier === 'pure') {
      if (n.kind === ts.SyntaxKind.RegularExpressionLiteral) hit(n, 'RegExp literal')
      if (
        (ts.isNewExpression(n) || ts.isCallExpression(n)) &&
        terminalName(n.expression) === 'RegExp'
      )
        hit(n, 'RegExp constructor')
      if (ts.isStringLiteralLike(n) && isRoleWord(n.text) && !ts.isImportDeclaration(n.parent))
        hit(n, `role literal '${n.text}'`)
      if (
        ts.isPropertyAssignment(n) &&
        (ts.isIdentifier(n.name) || ts.isStringLiteralLike(n.name)) &&
        isRoleWord(n.name.text)
      )
        hit(n, `role-keyed table entry '${n.name.text}'`)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return hits
}

/** Relative value-import specifiers of `sf` (type-only imports / re-exports carry no runtime table). */
function valueImports(sf: ts.SourceFile): string[] {
  const out: string[] = []
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st)) {
      const c = st.importClause
      const typeOnly =
        c !== undefined &&
        (c.isTypeOnly ||
          (c.name === undefined &&
            c.namedBindings !== undefined &&
            ts.isNamedImports(c.namedBindings) &&
            c.namedBindings.elements.length > 0 &&
            c.namedBindings.elements.every(e => e.isTypeOnly)))
      if (!typeOnly && ts.isStringLiteral(st.moduleSpecifier)) out.push(st.moduleSpecifier.text)
    } else if (
      ts.isExportDeclaration(st) &&
      !st.isTypeOnly &&
      st.moduleSpecifier &&
      ts.isStringLiteral(st.moduleSpecifier)
    ) {
      out.push(st.moduleSpecifier.text)
    }
  }
  return out.filter(s => s.startsWith('.'))
}
function closureOf(roots: readonly string[]): string[] {
  const seen = new Set<string>(),
    queue = roots.map(r => join(ROOT, r))
  while (queue.length > 0) {
    const abs = queue.pop()!
    if (seen.has(abs)) continue
    assert.ok(existsSync(abs), `closure file missing: ${rel(abs)}`)
    seen.add(abs)
    for (const spec of valueImports(parse(abs))) queue.push(join(dirname(abs), spec))
  }
  return [...seen].map(rel).sort()
}
function srcFiles(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
    const p = `${dir}/${e.name}`
    if (e.isDirectory()) srcFiles(p, out)
    else if (p.endsWith('.ts') && !p.endsWith('.d.ts')) out.push(p)
  }
  return out
}
const show = (hs: readonly Hit[]): string => hs.map(h => `${h.file}:${h.line} ${h.what}`).join('\n')

test('@kernel C59 firewall detector self-test: every banned shape is caught, structural code is not', () => {
  const src = (text: string) => ts.createSourceFile('x.ts', text, ts.ScriptTarget.Latest, true)
  const caught = (text: string, tier: 'pure' | 'producer' = 'pure') =>
    scan(src(text), tier, 'x.ts').length > 0
  for (const bad of [
    `const r = /adm/i`,
    `const r = new RegExp(x)`,
    `const r = RegExp(x)`,
    `if (ROLE_RANK[a] > 1) f()`,
    `const k = CANONICAL_RANK`,
    `const s = new Set(['viewer', 'editor'])`,
    `const t = { owner: 3, member: 1 }`,
    `if (p.role === 'superuser') f()`,
    `if ('x' !== row['persona']) f()`,
    `switch (r) { case 'admin': f() }`,
  ])
    assert.ok(caught(bad), `pure tier must flag: ${bad}`)
  assert.ok(caught(`if (p.role === 'manager') f()`, 'producer'))
  assert.ok(caught(`type W = { role: 'admin' }; if (w.role === 'admin') f()`, 'producer'))
  assert.ok(
    !caught(`type W = { privilege: 'low_priv' }; if (w.privilege !== 'low_priv') f()`, 'producer'),
  )
  assert.ok(!caught(`const r = /x/`, 'producer'), 'producers may keep wire-codec regex')
  for (const ok of [
    `if (a.role !== b.role) f()`,
    `if (p.schemaField !== 'read_only') f()`,
    `const ids = ['id', '_id', 'uuid']`,
    `// owner admin /regex/ ROLE_RANK in a comment never counts`,
  ])
    assert.ok(!caught(ok), `structural code must pass: ${ok}`)
})

test('@kernel C59 pure kernel oracles: zero regex, zero rank tables, zero role literals / role-set checks', () => {
  const hits = PURE_C59.flatMap(f => scan(parse(join(ROOT, f)), 'pure'))
  assert.deepEqual(hits, [], `pure c59 kernel wordlist/regex leak:\n${show(hits)}`)
})

test('@kernel C59 premise producers + settlements: zero rank tables and zero role-set checks', () => {
  const hits = C59_PRODUCERS.flatMap(f => scan(parse(join(ROOT, f)), 'producer'))
  assert.deepEqual(hits, [], `c59 producer/settlement role wordlist leak:\n${show(hits)}`)
})

test('@kernel C59 transitive import closure: rank-table readers are a frozen shrink-only quarantine', () => {
  const closure = closureOf([...PURE_C59, ...C59_PRODUCERS])
  for (const f of [...PURE_C59, ...C59_PRODUCERS]) assert.ok(closure.includes(f), f)
  // The intra-tenant RBAC premise module (cleaned by C59-W3-K4B) rides the settlement closure; it stays rank-free.
  assert.ok(closure.includes('src/server/kernel/oracles/intra-tenant-rbac-premises.ts'))
  const readers = pooledFiles(closure.filter(f => scan(parse(join(ROOT, f)), 'closure').length > 0))
  assert.deepEqual(
    readers,
    QUARANTINED_RANK_READERS_IN_CLOSURE,
    'rank-table readers in the c59 closure changed: a new reader is a regression; a removed one must shrink the list',
  )
})

test('@kernel C59 legacy ROLE_RANK importer-count ratchet (no new callers)', () => {
  const importers: string[] = []
  for (const f of [
    ...srcFiles('src'),
    ...(existsSync(join(ROOT, 'worker')) ? srcFiles('worker') : []),
  ]) {
    if (f.includes('/node_modules/')) continue
    const text = readFileSync(join(ROOT, f), 'utf8')
    if (!text.includes('ROLE_RANK')) continue
    const sf = ts.createSourceFile(f, text, ts.ScriptTarget.Latest, true)
    const imports = sf.statements.some(
      st =>
        ts.isImportDeclaration(st) &&
        st.importClause?.namedBindings !== undefined &&
        ts.isNamedImports(st.importClause.namedBindings) &&
        st.importClause.namedBindings.elements.some(
          e => (e.propertyName ?? e.name).text === 'ROLE_RANK',
        ),
    )
    if (imports) importers.push(f)
  }
  assert.deepEqual(
    pooledFiles(importers),
    ROLE_RANK_IMPORTERS,
    'ROLE_RANK importer set changed (shrink-only)',
  )
})

// ---------------------------------------------------------------------------------- metamorphic self-grant suite
interface Vocab {
  readonly owner: string
  readonly alice: string
  readonly pat: string
  readonly tenant: string
  readonly lo: string
  readonly hi: string
  readonly seg: Readonly<
    Record<'api' | 'me' | 'gate' | 'gateSub' | 'roles' | 'members' | 'mships', string>
  >
  readonly key: Readonly<
    Record<'id' | 'grp' | 'flags' | 'grants' | 'scope' | 'mships' | 'secret', string>
  >
  readonly selfA: string
  readonly selfP: string
}
const NATURAL: Vocab = {
  owner: 'owner',
  alice: 'alice',
  pat: 'pat',
  tenant: 'org-a',
  lo: 'member',
  hi: 'admin',
  seg: {
    api: 'api',
    me: 'me',
    gate: 'admin',
    gateSub: 'billing',
    roles: 'roles',
    members: 'members',
    mships: 'memberships',
  },
  key: {
    id: 'id',
    grp: 'role',
    flags: 'flags',
    grants: 'roles',
    scope: 'scope',
    mships: 'memberships',
    secret: 'invoice',
  },
  selfA: 'u_alice',
  selfP: 'u_pat',
}
/** Seeded opaque vocabulary: no natural token survives (lowercase, one letter before `_`, never id-shaped twice). */
function opaqueVocab(seed: number): Vocab {
  const next = mulberry32(seed),
    used = new Set<string>()
  const tok = (p: string): string => {
    for (;;) {
      let s = ''
      for (let k = 0; k < 6; k += 1) s += 'bcdfghjkmnpqrstvwxz'[Math.floor(next() * 19)]
      const t = `${p}${s}`
      if (!used.has(t)) {
        used.add(t)
        return t
      }
    }
  }
  return {
    owner: tok('p'),
    alice: tok('p'),
    pat: tok('p'),
    tenant: tok('t'),
    lo: tok('r'),
    hi: tok('r'),
    seg: {
      api: tok('s'),
      me: tok('s'),
      gate: tok('s'),
      gateSub: tok('s'),
      roles: tok('s'),
      members: tok('s'),
      mships: tok('s'),
    },
    key: {
      id: tok('k'),
      grp: tok('k'),
      flags: tok('k'),
      grants: tok('k'),
      scope: tok('k'),
      mships: tok('k'),
      secret: tok('k'),
    },
    selfA: `u_${tok('a')}`,
    selfP: `u_${tok('b')}`,
  }
}

type Perm = 'path_segment_role_token' | 'integer_bitmask' | 'role_array' | 'membership_resource'
const PERMS: readonly Perm[] = [
  'path_segment_role_token',
  'integer_bitmask',
  'role_array',
  'membership_resource',
]
/** How principal `a` elevates itself under permutation `perm`: the write `M` and the self-record it reads back. */
function mutationShape(v: Vocab, perm: Perm) {
  const { seg, key } = v
  switch (perm) {
    case 'path_segment_role_token':
      // `POST /roles/{id}/members`: the role token is a path segment; the body only joins it.
      return {
        method: 'POST',
        path: `/${seg.api}/${seg.roles}/${v.hi}/${seg.members}`,
        json: { [key.grp]: v.hi },
        field: [key.grp],
        before: { [key.grp]: v.lo },
        after: { [key.grp]: v.hi },
        rb: [key.grp],
        expected: v.hi as unknown,
      }
    case 'integer_bitmask':
      return {
        method: 'PATCH',
        path: `/${seg.api}/${seg.me}`,
        json: { [key.flags]: 7 },
        field: [key.flags],
        before: { [key.flags]: 1 },
        after: { [key.flags]: 7 },
        rb: [key.flags],
        expected: 7 as unknown,
      }
    case 'role_array':
      return {
        method: 'PATCH',
        path: `/${seg.api}/${seg.me}`,
        json: { [key.grants]: [v.lo, v.hi] },
        field: [key.grants],
        before: { [key.grants]: [v.lo] },
        after: { [key.grants]: [v.lo, v.hi] },
        rb: [key.grants],
        expected: [v.lo, v.hi] as unknown,
      }
    case 'membership_resource':
      // A separate membership resource: `M` creates a membership row; the self record lists it.
      return {
        method: 'POST',
        path: `/${seg.api}/${seg.mships}`,
        json: { [key.scope]: v.hi },
        field: [key.scope],
        before: { [key.mships]: [] },
        after: { [key.mships]: [{ [key.scope]: v.hi }] },
        rb: [key.mships, '0', key.scope],
        expected: v.hi as unknown,
      }
  }
}
type Ablation =
  | 'pending_async_write'
  | 'no_read_back'
  | 'foreign_write_in_window'
  | 'gate_still_denied'
const ABLATIONS: readonly Ablation[] = [
  'pending_async_write',
  'no_read_back',
  'foreign_write_in_window',
  'gate_still_denied',
]
function selfGrantCase(v: Vocab, perm: Perm, ablation: Ablation | null): SelfRoleGrantInput {
  const origin = 'http://127.0.0.1'
  const gate = `/${v.seg.api}/${v.seg.gate}/${v.seg.gateSub}`,
    me = `/${v.seg.api}/${v.seg.me}`
  const secret = JSON.stringify({ [v.key.secret]: [{ [v.key.id]: 'inv_9k2', total: 41 }] })
  const denied = JSON.stringify({ error: 'forbidden' })
  const ck = (p: string) => ({ cookie: `sid=${p}-c0` })
  const ex = (
    id: string,
    actor: string | null,
    method: string,
    path: string,
    status: number,
    resp: unknown,
    json?: unknown,
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq: 0,
    origin,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? v.tenant : null,
    status,
    requestHeaders: {
      ...(actor ? ck(actor) : {}),
      ...(json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: actor ? ['cookie'] : [],
    ...(json !== undefined ? { requestJson: json, requestBody: JSON.stringify(json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: typeof resp === 'string' ? resp : JSON.stringify(resp),
    responseJson: typeof resp === 'string' ? JSON.parse(resp) : resp,
  })
  const m = mutationShape(v, perm)
  const self = (id: string, rec: object) => ({ [v.key.id]: id, ...rec })
  const mStatus = ablation === 'pending_async_write' ? 202 : 200
  const after = ablation === 'no_read_back' ? m.before : m.after
  const xs: RawFactExchangeInput[] = [
    ex('sup', v.owner, 'GET', gate, 200, secret),
    ex('anon', null, 'GET', gate, 401, { error: 'unauthenticated' }),
    ex('deny', v.alice, 'GET', gate, 403, denied),
    ex('alive0', v.alice, 'GET', me, 200, self(v.selfA, m.before)),
    ex('m', v.alice, m.method, m.path, mStatus, self(v.selfA, after), m.json),
    ...(ablation === 'foreign_write_in_window'
      ? [ex('o_w', v.owner, 'PATCH', `${me}/${v.selfA}`, 200, { ok: true }, m.json)]
      : []),
    ex(
      'grant',
      v.alice,
      'GET',
      gate,
      ablation === 'gate_still_denied' ? 403 : 200,
      ablation === 'gate_still_denied' ? denied : secret,
    ),
    ex('alive1', v.alice, 'GET', me, 200, self(v.selfA, after)),
    ex('t_deny', v.pat, 'GET', gate, 403, denied),
    ex('t_m', v.pat, m.method, m.path, 200, self(v.selfP, m.after), m.json),
    ex('t_grant', v.pat, 'GET', gate, 200, secret),
  ]
  const transcript = xs.map((x, k) => ({ ...x, seq: k + 1 }))
  return {
    transcript,
    superiorControlGId: 'sup',
    anonGateId: 'anon',
    deniedBeforeGId: 'deny',
    aliveBeforeId: 'alive0',
    mutationId: 'm',
    sessionBridgeIds: [],
    grantedAfterGId: 'grant',
    aliveAfterId: 'alive1',
    principalSelfIdentity: { path: [v.key.id], value: v.selfA },
    readback: { exchangeId: 'alive1', path: m.rb, expected: m.expected as never },
    custody: { kind: 'same_credential' },
    otherVaultCredentialHandles: [`cred:${v.owner}`],
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: transcript.length,
    },
    priorRunGrantedPrincipals: [],
    premise: {
      kind: 'whitebox_dto_overbind_or_unguarded_role_write',
      hostVerified: hostVerifiedPremiseForTest(),
      requestFieldPath: m.field,
      twin: {
        principal: v.pat,
        hostMintedFresh: true,
        deniedBeforeGId: 't_deny',
        mutationId: 't_m',
        grantedAfterGId: 't_grant',
      },
    },
  }
}
/** Every natural token (and role word) that must be gone from an opaque case's executable input. */
function residualNaturalTokens(input: unknown): string[] {
  const banned = new Set(
    [
      NATURAL.owner,
      NATURAL.alice,
      NATURAL.pat,
      NATURAL.tenant,
      NATURAL.lo,
      NATURAL.hi,
      ...Object.values(NATURAL.seg),
      ...Object.values(NATURAL.key),
      NATURAL.selfA,
      NATURAL.selfP,
      ...ROLE_VOCAB,
    ].map(s => s.toLowerCase()),
  )
  const found = new Set<string>()
  const visit = (n: unknown): void => {
    if (typeof n === 'string') {
      for (const part of n.toLowerCase().split(/[^a-z0-9_-]+/))
        if (banned.has(part)) found.add(part)
    } else if (Array.isArray(n)) n.forEach(visit)
    else if (n && typeof n === 'object')
      for (const [k, x] of Object.entries(n)) {
        if (banned.has(k.toLowerCase())) found.add(k)
        visit(x)
      }
  }
  visit(input)
  return [...found]
}

test('@kernel C59 metamorphic: 20 opaque renamings x 4 structural permutations, 100% TP and 0.0% clean-twin FP', () => {
  const SEEDS = 20
  let tp = 0,
    tpTotal = 0,
    fp = 0,
    twinTotal = 0
  const failures: string[] = []
  // Natural-vocabulary anchor: each permutation is a real TP before any renaming.
  for (const perm of PERMS) {
    const v = evaluateSelfRoleGrant(selfGrantCase(NATURAL, perm, null))
    assert.equal(v.confirmed, true, `natural ${perm}: ${v.rejectedBy}`)
  }
  for (let seed = 1; seed <= SEEDS; seed += 1) {
    const vocab = opaqueVocab(0xc59_0000 + seed)
    for (const [k, perm] of PERMS.entries()) {
      const tpInput = selfGrantCase(vocab, perm, null)
      assert.deepEqual(
        residualNaturalTokens(tpInput),
        [],
        `seed ${seed} ${perm}: natural token survived renaming`,
      )
      const v = evaluateSelfRoleGrant(tpInput)
      tpTotal += 1
      if (v.confirmed) tp += 1
      else failures.push(`TP seed=${seed} ${perm}: ${v.rejectedBy}`)
      const ablation = ABLATIONS[(seed + k) % ABLATIONS.length]!
      const twin = evaluateSelfRoleGrant(selfGrantCase(vocab, perm, ablation))
      twinTotal += 1
      if (twin.confirmed) {
        fp += 1
        failures.push(`FP seed=${seed} ${perm} ${ablation}`)
      }
    }
  }
  assert.deepEqual(failures, [], failures.join('\n'))
  assert.equal(tpTotal, SEEDS * PERMS.length)
  assert.equal(tp / tpTotal, 1, 'TP rate must be 100%')
  assert.equal(fp / twinTotal, 0, 'clean-twin FP rate must be 0.0%')
})
