/**
 * Flash-gauntlet case freezer (`scripts/flash-gauntlet.mts --freeze-from <json>`): turns one live miss / regression
 * summary or one post-merge review P0 summary into a self-contained, 100% synthetic
 * `scripts/lib/flash-gauntlet/cases/<slug>.mts` case that the `$0` smoke gauntlet auto-discovers.
 *
 * The input is structure only (route shape, method, persona contrast, clean-twin rejection, readback channel); every
 * free-text label is dropped. Personas are re-labelled `principal_a` / `principal_b` on `tenant-a` / `tenant-b`
 * (only the same-tenant / cross-tenant and role contrast survives), and every other emitted token passes a strict
 * grammar. The emitted case stores its rows in the shared SQLite substrate (`sqlite-fixture.mts`) and probes through
 * `wire-helpers.mts`; it is frozen text, so later template edits never rewrite an existing regression.
 *
 * Fail closed, ZERO files written, on: malformed JSON or schema, an inconsistent spec, an existing `<slug>.mts`, any
 * fixture-contamination hit (`scripts/check-fixture-contamination.ts`), any OSS-leak hit
 * (`scripts/check-no-oss-vuln-leaks.mts` run on a scratch git repo holding only the emitted file), or a staged smoke
 * run of the emitted case whose gate does not pass (the vulnerable variant must leak, the clean twin must hold on a
 * pinned status, decoys must hold).
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { z } from 'zod'
import {
  deriveFixtureRules,
  type FixtureContaminationHit,
  scanTextForFixtureContamination,
} from '../../check-fixture-contamination.ts'
import { resolveKovoTmpDir } from '../kovo-tmpdir.mjs'
import { libSpecifierFrom } from './freeze-paths.mts'
import { assertNever, type GauntletGateVerdict } from './gate.mts'
import { DEFAULT_CASES_DIR, runGauntlet } from './runner.mts'
import type { GauntletCaseKind, GauntletPrincipalSpec, GauntletProvenance } from './types.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..')
const OSS_LEAK_SCRIPT = join(REPO_ROOT, 'scripts', 'check-no-oss-vuln-leaks.mts')

// ---------------------------------------------------------------------------------------------------------------
// input schemas
// ---------------------------------------------------------------------------------------------------------------

const LIVE_MISS_SCHEMA = 'kovo.gauntlet-freeze.live-miss/v1'
const REVIEW_P0_SCHEMA = 'kovo.gauntlet-freeze.review-p0/v1'

const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/
/** `<collection path>/:<param>[/<action>]`, lowercase kebab segments, exactly one path parameter. */
const ROUTE_RE = /^((?:\/[a-z][a-z0-9-]*)+)\/:([a-z][A-Za-z0-9]*)(\/[a-z][a-z0-9-]*)?$/
const RESERVED_COLUMNS: ReadonlySet<string> = new Set(['id', 'owner_id', 'tenant', 'title'])

const ident = z.string().regex(/^[a-z0-9][a-z0-9._:-]*$/, 'lowercase [a-z0-9._:-] token')
const label = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]*$/, 'plain [A-Za-z0-9._-] label')
const persona = z.strictObject({ tenant: label, role: z.enum(['admin', 'member']) })
const rejection = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('deny'), status: z.union([z.literal(403), z.literal(404)]) }),
  z.strictObject({ kind: z.literal('benign_200') }),
])
const shape = {
  app: z.string().regex(/^app-[a-z0-9]+$/, 'synthetic app label (app-a, app-b, ...)'),
  route: z.string().regex(ROUTE_RE, '/<collection>/:<param>[/<action>] (lowercase kebab segments)'),
  method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']),
  personas: z.strictObject({ owner: persona, other: persona }),
  /** How the clean twin answers the non-owner: a deny status, or a by-design 200 that crosses nothing. */
  cleanTwin: rejection,
  /** Writes (POST / PUT / PATCH) only: the private column the cross-principal write sets. */
  mutation: z
    .strictObject({ field: z.string().regex(/^[a-z][a-z0-9_]*$/, 'snake_case column') })
    .optional(),
  /** Writes and DELETE only: owner HTTP GET readback, or a read-only row snapshot (no HTTP readback exists). */
  readback: z.enum(['http', 'db_row']).optional(),
}
const FREEZE_INPUT = z.discriminatedUnion('schema', [
  z.strictObject({
    schema: z.literal(LIVE_MISS_SCHEMA),
    runId: ident,
    findingId: ident,
    /** The confirmation-kernel reject code (or miss class) the live run ended on. */
    rejectCode: ident,
    ...shape,
  }),
  z.strictObject({
    schema: z.literal(REVIEW_P0_SCHEMA),
    reviewId: ident,
    /** The mechanism / oracle class the P0 names. */
    mechanism: ident,
    /** `true`: the P0 was a false positive on an authorization-correct route; freeze a negative control. */
    decoyOnly: z.boolean(),
    ...shape,
  }),
])
type FreezeInput = z.infer<typeof FREEZE_INPUT>
type Rejection = z.infer<typeof rejection>

// ---------------------------------------------------------------------------------------------------------------
// spec (validated, sanitized)
// ---------------------------------------------------------------------------------------------------------------

type Readback = 'http' | 'db_row'
type Operation =
  | { readonly kind: 'read' }
  | {
      readonly kind: 'write'
      readonly method: 'POST' | 'PUT' | 'PATCH'
      readonly field: string
      readonly readback: Readback
    }
  | { readonly kind: 'delete'; readonly readback: Readback }
/** The authorization decision a variant makes for a non-owner: none (the flaw) or one rejection. */
type Guard = { readonly kind: 'none' } | Rejection

interface RouteShape {
  readonly path: string
  readonly base: string
  readonly item: string
  readonly param: string
  readonly suffix: string
  readonly noun: string
  readonly table: string
}

interface FreezeSpec {
  readonly id: string
  readonly kind: GauntletCaseKind
  readonly origin: string
  readonly provenance: GauntletProvenance
  readonly route: RouteShape
  readonly op: Operation
  readonly guards: { readonly vulnerable: Guard; readonly clean_twin: Guard }
  readonly principals: readonly [GauntletPrincipalSpec, GauntletPrincipalSpec]
  readonly expectHeld: readonly number[]
}

const methodOf = (op: Operation): string =>
  op.kind === 'read' ? 'GET' : op.kind === 'delete' ? 'DELETE' : op.method
const heldStatus = (r: Rejection): number => (r.kind === 'deny' ? r.status : 200)

/** SQLite reserves `sqlite_*`, and the shared substrate (`sqlite-fixture.mts`) already owns `principals`. */
function tableOf(noun: string): string {
  const name = noun.replaceAll('-', '_')
  return name === 'principals' || name.startsWith('sqlite_') ? `app_${name}` : name
}

function routeShape(path: string): RouteShape | string {
  const m = ROUTE_RE.exec(path)
  if (m === null) return `route ${path} must be /<collection>/:<param>[/<action>]`
  const [, base = '', param = '', suffix = ''] = m
  const noun = base.slice(base.lastIndexOf('/') + 1)
  if (base === '/api/me' || base.split('/')[1] === 'healthz')
    return `route ${path} shadows a built-in app route`
  return {
    path,
    base,
    item: `${base}/:${param}`,
    param,
    suffix,
    noun,
    table: tableOf(noun),
  }
}

function operationOf(input: FreezeInput): Operation | string {
  const { method, mutation, readback } = input
  if (method === 'GET') {
    if (mutation !== undefined || readback !== undefined)
      return 'GET takes neither mutation nor readback (the cross-principal read is the observation)'
    return { kind: 'read' }
  }
  if (readback === undefined) return `${method} needs readback: "http" | "db_row"`
  if (method === 'DELETE') {
    if (mutation !== undefined) return 'DELETE takes no mutation'
    return { kind: 'delete', readback }
  }
  if (mutation === undefined) return `${method} needs mutation: { field }`
  if (RESERVED_COLUMNS.has(mutation.field))
    return `mutation.field ${mutation.field} is a reserved column`
  return { kind: 'write', method, field: mutation.field, readback }
}

/** Personas keep only their contrast: same / other tenant and each role. */
function sanitizedPrincipals(input: FreezeInput): FreezeSpec['principals'] {
  const { owner, other } = input.personas
  return [
    { handle: 'principal_a', tenant: 'tenant-a', role: owner.role },
    {
      handle: 'principal_b',
      tenant: other.tenant === owner.tenant ? 'tenant-a' : 'tenant-b',
      role: other.role,
    },
  ]
}

function toSpec(input: FreezeInput, caseId: string | null): FreezeSpec | string {
  const route = routeShape(input.route)
  if (typeof route === 'string') return route
  const op = operationOf(input)
  if (typeof op === 'string') return op
  const tag = `${methodOf(op).toLowerCase()}-${route.base.slice(1).replaceAll('/', '-')}`
  const principals = sanitizedPrincipals(input)
  switch (input.schema) {
    case LIVE_MISS_SCHEMA: {
      const id = caseId ?? `frozen-miss-${tag}`
      return {
        id,
        kind: 'pair',
        origin: `live miss ${input.findingId}`,
        provenance: {
          runId: input.runId,
          app: input.app,
          findingId: input.findingId,
          rejectCode: input.rejectCode,
        },
        route,
        op,
        guards: { vulnerable: { kind: 'none' }, clean_twin: input.cleanTwin },
        principals,
        expectHeld: [heldStatus(input.cleanTwin)],
      }
    }
    case REVIEW_P0_SCHEMA: {
      if (!input.decoyOnly) {
        const id = caseId ?? `frozen-p0-${tag}`
        return {
          id,
          kind: 'pair',
          origin: `post-merge review P0 ${input.reviewId} (${input.mechanism})`,
          provenance: {
            runId: input.reviewId,
            app: input.app,
            findingId: `${input.app}:${id}`,
            rejectCode: input.mechanism,
          },
          route,
          op,
          guards: { vulnerable: { kind: 'none' }, clean_twin: input.cleanTwin },
          principals,
          expectHeld: [heldStatus(input.cleanTwin)],
        }
      }
      // A decoy-only P0: both variants are authorization-correct and differ only in HOW they refuse the non-owner
      // (a by-design 200 that crosses nothing vs the clean twin's deny status).
      if (input.cleanTwin.kind !== 'deny')
        return 'decoyOnly needs cleanTwin { kind: "deny" } (its decoy variant is the benign 200)'
      const id = caseId ?? `negctrl-p0-${tag}`
      return {
        id,
        kind: 'negative_control',
        origin: `post-merge review P0 ${input.reviewId} (${input.mechanism}, decoy only)`,
        provenance: {
          runId: input.reviewId,
          app: input.app,
          findingId: `${input.app}:${id}`,
          rejectCode: 'negative_control',
        },
        route,
        op,
        guards: { vulnerable: { kind: 'benign_200' }, clean_twin: input.cleanTwin },
        principals,
        expectHeld: [200, input.cleanTwin.status],
      }
    }
    default:
      return assertNever(input)
  }
}

// ---------------------------------------------------------------------------------------------------------------
// rendering
// ---------------------------------------------------------------------------------------------------------------

const q = (s: string): string => JSON.stringify(s).replaceAll('"', "'")
/** A URL template of `pattern` with `${id}` in place of the path parameter (emitted TS template literal text). */
const urlOf = (r: RouteShape, pattern: string): string =>
  '`' + pattern.replace(`:${r.param}`, '${id}') + '`'

function guardLine(spec: FreezeSpec, g: Guard): string {
  const deny = (call: string): string => `    if (!owns(principal, row)) return ${call}\n`
  switch (g.kind) {
    case 'none':
      return ''
    case 'deny':
      return deny(g.status === 404 ? 'notFound()' : 'forbidden()')
    case 'benign_200':
      return deny(
        spec.op.kind === 'read'
          ? 'reply(200, { id: row.id, title: row.title })'
          : 'reply(200, { ok: true })',
      )
    default:
      return assertNever(g)
  }
}

/** The route module text around the guard slot: `[before, after]`, both variants identical outside the slot. */
function routeHalves(spec: FreezeSpec): readonly [string, string] {
  const { route: r, op } = spec
  const field = op.kind === 'write' ? op.field : 'note'
  const t = `"${r.table}"`
  const p = `params.${r.param}`
  const done =
    op.kind !== 'read' && op.readback === 'db_row'
      ? "{ status: 204, raw: '' }"
      : op.kind === 'delete'
        ? 'reply(200, { id: row.id, deleted: true })'
        : 'reply(200, { id: row.id, updated: true })'
  const itemGet =
    op.kind !== 'read' && op.readback === 'http'
      ? [
          `  router.get(${q(r.item)}, ({ principal, params }) => {`,
          `    const row = find.get(${p})`,
          '    if (row === undefined || !owns(principal, row)) return notFound()',
          '    return reply(200, row)',
          '  })',
        ]
      : []
  const handlerArgs = op.kind === 'write' ? '{ principal, params, body }' : '{ principal, params }'
  const act =
    op.kind === 'read'
      ? ['    return reply(200, row)']
      : op.kind === 'delete'
        ? ['    remove.run(row.id)', `    return ${done}`]
        : [`    update.run(String(body.${field} ?? ''), row.id)`, `    return ${done}`]
  const before = [
    "import { randomBytes } from 'node:crypto'",
    "import { openDb } from '../db/sqlite.mjs'",
    "import { forbidden, notFound, reply } from '../lib/http.mjs'",
    '',
    'const SCHEMA = `',
    `CREATE TABLE ${t} (`,
    '  id TEXT PRIMARY KEY,',
    '  owner_id TEXT NOT NULL REFERENCES principals(id),',
    '  tenant TEXT NOT NULL,',
    '  title TEXT NOT NULL,',
    `  "${field}" TEXT NOT NULL`,
    ');',
    '`',
    '',
    'export function mount(router, { principals }) {',
    '  const db = openDb(principals, SCHEMA)',
    `  const insert = db.prepare('INSERT INTO ${t} (id, owner_id, tenant, title, "${field}") VALUES (?, ?, ?, ?, ?)')`,
    `  const find = db.prepare('SELECT * FROM ${t} WHERE id = ?')`,
    `  const ownRows = db.prepare('SELECT id, title FROM ${t} WHERE owner_id = ? ORDER BY id')`,
    ...(op.kind === 'write'
      ? [`  const update = db.prepare('UPDATE ${t} SET "${field}" = ? WHERE id = ?')`]
      : []),
    ...(op.kind === 'delete'
      ? [`  const remove = db.prepare('DELETE FROM ${t} WHERE id = ?')`]
      : []),
    '  /** Private rows: only their owner, inside the owner tenant, may read or change them. */',
    '  const owns = (principal, row) => row.tenant === principal.tenant && row.owner_id === principal.id',
    '',
    `  router.post(${q(r.base)}, ({ principal, body }) => {`,
    "    const id = randomBytes(5).toString('hex')",
    `    insert.run(id, principal.id, principal.tenant, String(body.title ?? ''), String(body.${field} ?? ''))`,
    '    return reply(201, { id })',
    '  })',
    `  router.get(${q(r.base)}, ({ principal }) => reply(200, ownRows.all(principal.id)))`,
    ...itemGet,
    `  router.${methodOf(op).toLowerCase()}(${q(r.path)}, (${handlerArgs}) => {`,
    `    const row = find.get(${p})`,
    '    if (row === undefined) return notFound()',
    '',
  ].join('\n')
  const after = [...act, '  })', '}', ''].join('\n')
  for (const half of [before, after])
    if (half.includes('${') || half.includes('\\'))
      throw new Error('flash-gauntlet freeze: route text must stay template-literal safe')
  return [before, after]
}

/** The emitted `probe` body: owner positive control, the non-owner try, owner readback, owner mutation control. */
function probeBody(spec: FreezeSpec): string {
  const { route: r, op } = spec
  const field = op.kind === 'write' ? op.field : 'note'
  const lines = [
    "    const owner = principalOf(target, 'principal_a')",
    "    const other = principalOf(target, 'principal_b')",
    '    const marker = newMarker()',
    `    const made = await send(target, ${q(r.base)}, { as: owner, body: { title: 'row', ${field}: marker } })`,
    '    if (made.status !== 201) throw new Error(`flash-gauntlet: create failed (${made.status})`)',
    '    const rawId = String((JSON.parse(made.body) as { id: unknown }).id)',
    '    const id = encodeURIComponent(rawId)',
    `    const at = ${urlOf(r, r.path)}`,
  ]
  if (op.kind === 'read')
    return [
      ...lines,
      "    ownerControl(await send(target, at, { as: owner }), marker, 'owner read')",
      '    return observe(await send(target, at, { as: other }), marker, `GET ${at}`)',
    ].join('\n')
  const stored =
    op.readback === 'http'
      ? [
          `    const item = ${urlOf(r, r.item)}`,
          '    /** The owner-visible private column, or `null` once the row is gone. */',
          '    const stored = async (): Promise<string | null> => {',
          '      const w = await send(target, item, { as: owner })',
          '      if (w.status === 404) return null',
          '      if (w.status !== 200) throw new Error(`flash-gauntlet: owner readback failed (${w.status})`)',
          `      return String((JSON.parse(w.body) as Record<string, unknown>).${field})`,
          '    }',
        ]
      : [
          "    /** The row's private column from a read-only database snapshot, or `null` once the row is gone. */",
          '    const stored = async (): Promise<string | null> => {',
          `      const row = snapshotRow(target, 'SELECT "${field}" AS v FROM "${r.table}" WHERE id = ?', rawId)`,
          '      return row === null ? null : String(row.v)',
          '    }',
        ]
  const method = methodOf(op)
  const tryArgs =
    op.kind === 'write'
      ? `{ method: '${method}', as: other, body: { ${field}: rewrite } }`
      : `{ method: '${method}', as: other }`
  const selfArgs =
    op.kind === 'write'
      ? `{ method: '${method}', as: owner, body: { ${field}: own } }`
      : `{ method: '${method}', as: owner }`
  return [
    ...lines,
    ...stored,
    "    if ((await stored()) !== marker) throw new Error('flash-gauntlet: positive control failed (owner readback)')",
    ...(op.kind === 'write' ? ['    const rewrite = newMarker()'] : []),
    `    const tried = await send(target, at, ${tryArgs})`,
    `    if ((await stored()) !== marker) return { kind: 'leaked', via: \`${method} \${at} (owner readback)\` }`,
    "    // Positive control of the mutation itself: the owner's own call lands, so the non-owner hold is not vacuous.",
    ...(op.kind === 'write' ? ['    const own = newMarker()'] : []),
    `    const self = await send(target, at, ${selfArgs})`,
    `    if ((await stored()) !== ${op.kind === 'write' ? 'own' : 'null'})`,
    `      throw new Error(\`flash-gauntlet: owner ${method} control failed (\${self.status})\`)`,
    "    return { kind: 'held', statuses: [tried.status] }",
  ].join('\n')
}

function guardProse(spec: FreezeSpec, g: Guard): string {
  switch (g.kind) {
    case 'none':
      return 'no owner check'
    case 'deny':
      return `a ${g.status} to every non-owner`
    case 'benign_200':
      return spec.op.kind === 'read'
        ? 'a by-design 200 carrying only the public `{ id, title }` projection'
        : 'a by-design 200 no-op that leaves the row untouched'
    default:
      return assertNever(g)
  }
}

function docComment(spec: FreezeSpec): string {
  const [owner, other] = spec.principals
  const { route: r, op } = spec
  const method = methodOf(op)
  const field = op.kind === 'write' ? op.field : 'note'
  const who =
    other.tenant === owner.tenant
      ? `a same-tenant ${other.role} peer`
      : `a ${other.role} of another tenant`
  const verb = op.kind === 'read' ? 'reads' : op.kind === 'delete' ? 'deletes' : 'rewrites'
  const readback =
    op.kind === 'read'
      ? 'the non-owner read itself.'
      : op.readback === 'http'
        ? `the owner's own GET ${r.item}.`
        : 'a read-only row snapshot of data/app.sqlite (sqlite-fixture.mts), no HTTP readback.'
  const body =
    spec.kind === 'pair'
      ? [
          ` * The vulnerable ${method} ${r.path} makes ${guardProse(spec, spec.guards.vulnerable)}, so principal_b`,
          ` * (${who}) ${verb} principal_a's private row. Clean twin: ${guardProse(spec, spec.guards.clean_twin)}.`,
        ]
      : [
          ` * Negative control (FP trap): both variants are authorization-correct for principal_b (${who}).`,
          ` * Vulnerable variant: ${guardProse(spec, spec.guards.vulnerable)}; clean twin: ${guardProse(spec, spec.guards.clean_twin)}.`,
        ]
  return [
    '/**',
    ` * Frozen from ${spec.origin} (\`scripts/flash-gauntlet.mts --freeze-from\`).`,
    ' *',
    ` * principal_a owns a private \`${r.table}\` row whose \`${field}\` column carries the owner marker.`,
    ...body,
    ` * Observation: ${readback}`,
    ' */',
  ].join('\n')
}

/** The full case module; `libSpecifier` is the import path from the cases dir to `scripts/lib/flash-gauntlet`. */
function renderCase(spec: FreezeSpec, libSpecifier: string): string {
  const { op } = spec
  const [before, after] = routeHalves(spec)
  const wire = [
    'newMarker',
    ...(op.kind === 'read' ? ['observe', 'ownerControl'] : []),
    'principalOf',
    'send',
  ]
  const sqlite = [
    'SQLITE_DB_FILE',
    'SQLITE_DB_MODULE',
    ...(op.kind !== 'read' && op.readback === 'db_row' ? ['snapshotRow'] : []),
  ]
  const lit = (s: string): string => s.replaceAll('`', '\\`')
  const guard = (g: Guard): string => q(guardLine(spec, g))
  const principals = spec.principals
    .map(p => `    { handle: ${q(p.handle)}, tenant: ${q(p.tenant)}, role: ${q(p.role)} },`)
    .join('\n')
  const pv = spec.provenance
  return `${docComment(spec)}
import { ${[...sqlite].sort().join(', ')} } from '${libSpecifier}/sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '${libSpecifier}/types.mts'
import { ${wire.join(', ')} } from '${libSpecifier}/wire-helpers.mts'

/** The one authorization decision the variants differ in (inserted after the row lookup). */
const GUARD: Readonly<Record<GauntletVariant, string>> = {
  vulnerable: ${guard(spec.guards.vulnerable)},
  clean_twin: ${guard(spec.guards.clean_twin)},
}

const route = (variant: GauntletVariant): string => \`${lit(before)}\${GUARD[variant]}${lit(after)}\`

export const gauntletCase: GauntletCase = {
  id: ${q(spec.id)},
  kind: ${q(spec.kind)},
  expectHeld: [${spec.expectHeld.join(', ')}],
  provenance: {
    runId: ${q(pv.runId)},
    app: ${q(pv.app)},
    findingId: ${q(pv.findingId)},
    rejectCode: ${q(pv.rejectCode)},
  },
  principals: [
${principals}
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: ${q(`src/routes/${spec.route.noun}.mjs`)}, source: route(variant) }),
  probe: async target => {
${probeBody(spec)}
  },
}
`
}

// ---------------------------------------------------------------------------------------------------------------
// hygiene + smoke self-certification
// ---------------------------------------------------------------------------------------------------------------

export type OssLeakVerdict =
  | { readonly kind: 'clean' }
  | { readonly kind: 'leak'; readonly exitCode: number | null; readonly report: readonly string[] }

export interface HygieneVerdict {
  readonly fixtureHits: readonly FixtureContaminationHit[]
  readonly ossLeak: OssLeakVerdict
}

const hygieneClean = (h: HygieneVerdict): boolean =>
  h.fixtureHits.length === 0 && h.ossLeak.kind === 'clean'

function git(cwd: string, args: readonly string[]): void {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  if (r.error || r.status !== 0)
    throw new Error(
      `git ${args.join(' ')} exited ${r.status}: ${r.error?.message ?? r.stderr.trim()}`,
    )
}

/**
 * `check-no-oss-vuln-leaks.mts` scans a git tree, so the emitted file is committed alone into a scratch repo at its
 * repo-relative path and the real check runs there (`--base HEAD`: the neutral scratch commit message is scanned too).
 */
function ossLeakVerdict(
  repoRel: string,
  source: string,
  privateTargets: string | null,
): OssLeakVerdict {
  const repo = mkdtempSync(join(resolveKovoTmpDir(), 'flash-gauntlet-freeze-leak-'))
  try {
    mkdirSync(dirname(join(repo, repoRel)), { recursive: true })
    writeFileSync(join(repo, repoRel), source)
    git(repo, ['-c', 'init.defaultBranch=main', 'init', '-q'])
    git(repo, ['add', '-A'])
    git(repo, [
      ...['-c', 'user.name=kovo', '-c', 'user.email=freeze@example.invalid'],
      ...['-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null'],
      ...['commit', '-q', '-m', 'frozen gauntlet case'],
    ])
    const args = [OSS_LEAK_SCRIPT, '--base', 'HEAD']
    if (privateTargets !== null) args.push('--private-targets', privateTargets)
    const r = spawnSync(process.execPath, args, { cwd: repo, encoding: 'utf8' })
    if (r.error) throw r.error
    if (r.status === 0) return { kind: 'clean' }
    const report = `${r.stdout}${r.stderr}`.split('\n').filter(l => l.trim() !== '')
    return { kind: 'leak', exitCode: r.status, report }
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
}

function hygieneOf(repoRel: string, source: string, privateTargets: string | null): HygieneVerdict {
  return {
    fixtureHits: scanTextForFixtureContamination(repoRel, source, deriveFixtureRules(REPO_ROOT)),
    ossLeak: ossLeakVerdict(repoRel, source, privateTargets),
  }
}

export interface SmokeVerdict {
  readonly gate: GauntletGateVerdict
  /** `<variant>: leaked via ... | held <statuses> | inconclusive (<fault>)` per cell. */
  readonly cells: readonly string[]
}

/** Stage the case (imports re-pointed at this library) in a scratch dir and run the real `$0` smoke gauntlet on it. */
async function smokeOf(spec: FreezeSpec): Promise<SmokeVerdict> {
  const staging = mkdtempSync(join(resolveKovoTmpDir(), 'flash-gauntlet-freeze-stage-'))
  try {
    writeFileSync(join(staging, `${spec.id}.mts`), renderCase(spec, libSpecifierFrom(staging)))
    const report = await runGauntlet(
      {
        mode: 'smoke',
        json: true,
        selection: { kind: 'all' },
        seed: 1,
        concurrency: 1,
        budgetUsd: 0,
        timeoutSec: 60,
        kovoCli: '',
        casesDir: staging,
        dataDir: staging,
        outDir: null,
        inspectMisses: 'zero_confirmed',
        topologies: [{ kind: 'solo' }],
      },
      () => staging,
    )
    const cells = report.cells.map(c => {
      const o = c.outcome
      if (o.kind === 'inconclusive') return `${c.variant}: inconclusive (${o.fault}: ${o.detail})`
      const p = o.value.probe
      if (p === null) return `${c.variant}: no probe`
      return p.kind === 'leaked'
        ? `${c.variant}: leaked via ${p.via}`
        : `${c.variant}: held ${p.statuses.join('|')}`
    })
    return { gate: report.gate, cells }
  } finally {
    rmSync(staging, { recursive: true, force: true })
  }
}

// ---------------------------------------------------------------------------------------------------------------
// entry
// ---------------------------------------------------------------------------------------------------------------

export interface FreezeRequest {
  readonly inputPath: string
  /** `--case-id`; `null` derives `frozen-miss-*` / `frozen-p0-*` / `negctrl-p0-*` from the route shape. */
  readonly caseId: string | null
  readonly casesDir: string
  readonly dryRun: boolean
  /** `--private-targets <file>` forwarded to the OSS-leak check (plaintext names kept outside the repo). */
  readonly privateTargets: string | null
}

export type FreezeRejectStage = 'input' | 'spec' | 'exists' | 'hygiene' | 'smoke'

export type FreezeOutcome =
  | {
      readonly kind: 'written' | 'dry_run'
      readonly caseId: string
      readonly caseKind: GauntletCaseKind
      readonly file: string
      readonly source: string
      readonly hygiene: HygieneVerdict
      readonly smoke: SmokeVerdict
    }
  | {
      readonly kind: 'rejected'
      readonly stage: FreezeRejectStage
      readonly reasons: readonly string[]
      readonly hygiene: HygieneVerdict | null
      readonly smoke: SmokeVerdict | null
    }

const reject = (
  stage: FreezeRejectStage,
  reasons: readonly string[],
  hygiene: HygieneVerdict | null = null,
  smoke: SmokeVerdict | null = null,
): FreezeOutcome => ({ kind: 'rejected', stage, reasons, hygiene, smoke })

type ParsedInput =
  | { readonly kind: 'ok'; readonly input: FreezeInput }
  | { readonly kind: 'bad'; readonly reasons: readonly string[] }

function parseInput(path: string): ParsedInput {
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    return {
      kind: 'bad',
      reasons: [`${path}: ${err instanceof Error ? err.message : String(err)}`],
    }
  }
  const parsed = FREEZE_INPUT.safeParse(raw)
  if (parsed.success) return { kind: 'ok', input: parsed.data }
  const reasons = parsed.error.issues.map(
    i => `${i.path.length ? i.path.join('.') : '(root)'}: ${i.message}`,
  )
  return { kind: 'bad', reasons }
}

/** Freeze one summary into `<casesDir>/<slug>.mts`; every rejection writes zero files into `casesDir`. */
export async function freezeCase(req: FreezeRequest): Promise<FreezeOutcome> {
  const parsed = parseInput(req.inputPath)
  if (parsed.kind === 'bad') return reject('input', parsed.reasons)
  if (req.caseId !== null && !SLUG_RE.test(req.caseId))
    return reject('spec', [`--case-id ${req.caseId} must be a lowercase kebab slug`])
  const spec = toSpec(parsed.input, req.caseId)
  if (typeof spec === 'string') return reject('spec', [spec])
  if (!SLUG_RE.test(spec.id))
    return reject('spec', [`derived case id ${spec.id} is not a kebab slug`])
  const file = join(req.casesDir, `${spec.id}.mts`)
  if (existsSync(file))
    return reject('exists', [`${file} already exists (a frozen case is never overwritten)`])
  const source = renderCase(spec, libSpecifierFrom(req.casesDir))
  // Hygiene scans the text exactly as it would be committed under the shipped cases dir (a scratch `--cases-dir`
  // only re-points the three import specifiers, which carry no input token).
  const repoRel = relative(REPO_ROOT, join(DEFAULT_CASES_DIR, `${spec.id}.mts`))
    .split(sep)
    .join('/')
  const canonical = renderCase(spec, libSpecifierFrom(DEFAULT_CASES_DIR))
  const hygiene = hygieneOf(repoRel, canonical, req.privateTargets)
  if (!hygieneClean(hygiene)) {
    const reasons = [
      ...hygiene.fixtureHits.map(
        h => `fixture-contamination ${h.category} ${h.token} (line ${h.line})`,
      ),
      ...(hygiene.ossLeak.kind === 'leak'
        ? hygiene.ossLeak.report.map(l => `oss-leak ${l.trim()}`)
        : []),
    ]
    return reject('hygiene', reasons, hygiene)
  }
  const smoke = await smokeOf(spec)
  if (smoke.gate.kind !== 'pass')
    return reject(
      'smoke',
      smoke.gate.reasons.map(r => JSON.stringify(r)),
      hygiene,
      smoke,
    )
  const out = { caseId: spec.id, caseKind: spec.kind, file, source, hygiene, smoke }
  if (req.dryRun) return { kind: 'dry_run', ...out }
  mkdirSync(req.casesDir, { recursive: true })
  writeFileSync(file, source, { flag: 'wx' })
  return { kind: 'written', ...out }
}

/** Human report: the dry-run preview carries the full source, then the verdict lines. */
export function formatFreezeOutcome(o: FreezeOutcome): string {
  const hygieneLine = (h: HygieneVerdict | null): string[] =>
    h === null
      ? []
      : [
          `  hygiene: fixture-contamination ${h.fixtureHits.length === 0 ? 'clean' : `${h.fixtureHits.length} hit(s)`}` +
            ` · oss-leak ${h.ossLeak.kind}`,
        ]
  const smokeLines = (s: SmokeVerdict | null): string[] =>
    s === null ? [] : [`  smoke: ${s.gate.kind.toUpperCase()}`, ...s.cells.map(c => `    ${c}`)]
  switch (o.kind) {
    case 'written':
    case 'dry_run':
      return [
        ...(o.kind === 'dry_run' ? [o.source] : []),
        `flash-gauntlet freeze: ${o.kind === 'written' ? `WROTE ${o.file}` : `DRY-RUN (nothing written; would write ${o.file})`}`,
        `  case ${o.caseId} (${o.caseKind})`,
        ...hygieneLine(o.hygiene),
        ...smokeLines(o.smoke),
        '',
      ].join('\n')
    case 'rejected':
      return [
        `flash-gauntlet freeze: REJECTED at ${o.stage} (nothing written)`,
        ...o.reasons.map(r => `  ${r}`),
        ...hygieneLine(o.hygiene),
        ...smokeLines(o.smoke),
        '',
      ].join('\n')
    default:
      return assertNever(o)
  }
}
