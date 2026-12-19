/**
 * C101 Wave 0 (`$0 / <20s`) deterministic falsifiers, run BEFORE the C101 Wave 1-2 kernel changes land:
 *
 * - F0-1 corpus default-premise census: every parity-corpus case whose verdict rests on a role premise
 *   (`whitebox_guard`, `schema_role_annotation`, `role_defining_mutation`, `declared_policy`,
 *   `calibrated_capability`), whether the premise is a pin literal, a pin helper, embedded in the corpus case, or the
 *   silent `RBAC_PREMISE_KEY_ROTATION` default the parity pin injects for any `targetTenant` pin without a premise.
 *   Cases are grouped by `expected.confirmed` and the pinned `rejectedBy` code (pin-signatures), so a re-key can be
 *   checked non-vacuously (no FP pin may silently pass on `missing_role_restriction_premise`).
 * - F0-2 Proof-GT denominators: per-vulnClass finding/decoy counts, `missing_role_restriction_premise` hits, and the
 *   decoy `explicitlyRejected / evaluated` denominator of a `proof_gt_replay_report_v2` report (`--proof-gt`, else
 *   `~/runs/proof-gt-latest.json` when present), plus the replay hard gate
 *   `fpP0 === 0 && explicitlyRejectedTwins === decoysChecked` (`decoyGate`).
 * - F0-3 HEAD off-wire FP_P0 reproduction: AST checks that `kovo policy draft` stamps `decision: UNREVIEWED` and
 *   whether lead admission synthesizes a `whitebox_guard` premise.
 *
 * Read-only; no network, LLM, clock or env reads beyond `os.homedir()`. Exit 0 ok, 2 usage / unreadable input.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'
import {
  decoyGate,
  PROOF_GT_REPORT_SCHEMA,
  type ProofGtVerdictKind,
} from './lib/proof-gt-pair-accounting.mts'

const USAGE = 'Usage: node scripts/wire-policy-falsifiers.mts [--json] [--proof-gt <report.json>]'
const SCHEMA = 'wire_policy_falsifiers_v1'
const PREMISE_KINDS = [
  'whitebox_guard',
  'schema_role_annotation',
  'role_defining_mutation',
  'declared_policy',
  'calibrated_capability',
] as const
const DEFAULT_INJECTION_HELPER = 'RBAC_PREMISE_KEY_ROTATION'
const PIN_TABLE = 'INTRA_RBAC_PINS'
const MISSING_PREMISE_CODE = 'missing_role_restriction_premise'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(ROOT, 'tests/parity/corpus')
const SIGNATURE_DIR = join(ROOT, 'tests/parity/pin-signatures')
const PIN_TEST = join(ROOT, 'tests/kernel-parity-pin.test.ts')
const POLICY_CLI = join(ROOT, 'src/server/app/cli/policy-cli.ts')
const LEAD_ADMISSION = join(ROOT, 'src/server/verify/leads/lead-admission.ts')

class UsageError extends Error {}

type PremiseSource = 'pin_literal' | 'pin_helper' | 'default_injection' | 'corpus_embedded'

interface PremiseUse {
  readonly source: PremiseSource
  readonly kind: string
  /** Pin helper / default helper name, or the corpus top-level field holding the premise. */
  readonly via: string
}

interface CensusRow {
  readonly id: string
  readonly side: string
  readonly expectedConfirmed: boolean
  readonly signature: string | null
  readonly rejectedBy: string | null
  readonly premises: readonly PremiseUse[]
}

interface Group {
  count: number
  byPremiseKind: Record<string, number>
  bySource: Record<string, number>
  byRejectedBy: Record<string, number>
  ids: string[]
}

const isPremiseKind = (k: string): boolean => (PREMISE_KINDS as readonly string[]).includes(k)
const sortRecord = (m: Record<string, number>): Record<string, number> =>
  Object.fromEntries(Object.entries(m).sort((a, b) => a[0].localeCompare(b[0])))
const bump = (m: Record<string, number>, k: string): void => {
  m[k] = (m[k] ?? 0) + 1
}

function readJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new UsageError(`${path}: unreadable JSON (${(err as Error).message})`)
  }
}

function parseSource(path: string): ts.SourceFile {
  return ts.createSourceFile(
    path,
    readFileSync(path, 'utf8'),
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  )
}

function propName(p: ts.ObjectLiteralElementLike): string | null {
  if (!p.name) return null
  if (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) return p.name.text
  return null
}

function stringProp(obj: ts.ObjectLiteralExpression, name: string): string | null {
  for (const p of obj.properties) {
    if (ts.isPropertyAssignment(p) && propName(p) === name && ts.isStringLiteralLike(p.initializer))
      return p.initializer.text
  }
  return null
}

const unwrap = unwrapExpression

/** Top-level `kind` of every object literal a helper returns (function decl or arrow const). */
function helperReturnKinds(sf: ts.SourceFile): Map<string, string[]> {
  const out = new Map<string, string[]>()
  const returned = (body: ts.ConciseBody): string[] => {
    const kinds: string[] = []
    const take = (e: ts.Expression): void => {
      const u = unwrap(e)
      if (ts.isObjectLiteralExpression(u)) {
        const k = stringProp(u, 'kind')
        if (k !== null) kinds.push(k)
      }
    }
    if (!ts.isBlock(body)) take(body)
    else {
      const visit = (n: ts.Node): void => {
        if (ts.isFunctionLike(n)) return
        if (ts.isReturnStatement(n) && n.expression) take(n.expression)
        ts.forEachChild(n, visit)
      }
      body.statements.forEach(visit)
    }
    return [...new Set(kinds)].sort()
  }
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name && st.body) out.set(st.name.text, returned(st.body))
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        const init = d.initializer && unwrap(d.initializer)
        if (
          ts.isIdentifier(d.name) &&
          init &&
          (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
        )
          out.set(d.name.text, returned(init.body))
      }
    }
  }
  return out
}

function findPinTable(sf: ts.SourceFile): ts.ObjectLiteralExpression {
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue
    for (const d of st.declarationList.declarations) {
      const init = d.initializer && unwrap(d.initializer)
      if (
        ts.isIdentifier(d.name) &&
        d.name.text === PIN_TABLE &&
        init &&
        ts.isObjectLiteralExpression(init)
      )
        return init
    }
  }
  throw new UsageError(`${PIN_TEST}: ${PIN_TABLE} object literal not found (fail closed)`)
}

/** Premise uses per pinned case id from the parity pin's intra-tenant RBAC table. */
function pinPremises(): Map<string, PremiseUse[]> {
  const sf = parseSource(PIN_TEST)
  const helpers = helperReturnKinds(sf)
  const defaultKinds = helpers.get(DEFAULT_INJECTION_HELPER)
  if (!defaultKinds?.length)
    throw new UsageError(`${PIN_TEST}: ${DEFAULT_INJECTION_HELPER} not resolvable`)
  const out = new Map<string, PremiseUse[]>()
  for (const entry of findPinTable(sf).properties) {
    const id = propName(entry)
    if (id === null || !ts.isPropertyAssignment(entry)) continue
    const cfg = unwrap(entry.initializer)
    if (!ts.isObjectLiteralExpression(cfg)) continue
    const props = new Map(
      cfg.properties
        .filter(ts.isPropertyAssignment)
        .map(p => [propName(p), unwrap(p.initializer)] as const),
    )
    const premise = props.get('premise')
    const uses: PremiseUse[] = []
    if (premise && ts.isObjectLiteralExpression(premise)) {
      // Object-literal evaluation order: the last `kind` wins, whether written or spread from a helper call.
      let last: PremiseUse = { source: 'pin_literal', kind: 'unresolved', via: PIN_TABLE }
      for (const p of premise.properties) {
        if (
          ts.isPropertyAssignment(p) &&
          propName(p) === 'kind' &&
          ts.isStringLiteralLike(p.initializer)
        )
          last = { source: 'pin_literal', kind: p.initializer.text, via: PIN_TABLE }
        const spread = ts.isSpreadAssignment(p) ? unwrap(p.expression) : null
        if (spread && ts.isCallExpression(spread) && ts.isIdentifier(spread.expression)) {
          const kinds = helpers.get(spread.expression.text) ?? []
          last = {
            source: 'pin_helper',
            kind: kinds.length === 1 ? kinds[0]! : 'unresolved',
            via: spread.expression.text,
          }
        }
      }
      uses.push(last)
    } else if (premise && ts.isCallExpression(premise) && ts.isIdentifier(premise.expression)) {
      const name = premise.expression.text
      for (const kind of helpers.get(name) ?? ['unresolved'])
        uses.push({ source: 'pin_helper', kind, via: name })
    } else if (premise) {
      uses.push({ source: 'pin_literal', kind: 'unresolved', via: PIN_TABLE })
    } else if (props.has('targetTenant')) {
      for (const kind of defaultKinds)
        uses.push({ source: 'default_injection', kind, via: DEFAULT_INJECTION_HELPER })
    }
    out.set(id, uses)
  }
  return out
}

function corpusEmbedded(doc: unknown): PremiseUse[] {
  const uses: PremiseUse[] = []
  const walk = (v: unknown, top: string): void => {
    if (Array.isArray(v)) v.forEach(x => walk(x, top))
    else if (v && typeof v === 'object') {
      const kind = (v as { kind?: unknown }).kind
      if (typeof kind === 'string' && isPremiseKind(kind))
        uses.push({ source: 'corpus_embedded', kind, via: top })
      for (const x of Object.values(v)) walk(x, top)
    }
  }
  if (doc && typeof doc === 'object') for (const [k, v] of Object.entries(doc)) walk(v, k)
  return uses
}

function signatureOf(id: string): string | null {
  const p = join(SIGNATURE_DIR, `${id}.json`)
  if (!existsSync(p)) return null
  const sig = (readJson(p) as { signature?: unknown }).signature
  return typeof sig === 'string' ? sig : null
}

function newGroup(): Group {
  return { count: 0, byPremiseKind: {}, bySource: {}, byRejectedBy: {}, ids: [] }
}

function census() {
  const pins = pinPremises()
  const rows: CensusRow[] = []
  const files = readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json'))
    .sort()
  const corpusIds = new Set<string>()
  const missingPremisePinned: { id: string; expectedConfirmed: boolean; hasPremise: boolean }[] = []
  for (const f of files) {
    const doc = readJson(join(CORPUS_DIR, f)) as {
      id?: unknown
      side?: unknown
      expected?: { confirmed?: unknown }
    }
    if (typeof doc.id !== 'string' || typeof doc.expected?.confirmed !== 'boolean')
      throw new UsageError(`${f}: corpus case without id / expected.confirmed (fail closed)`)
    corpusIds.add(doc.id)
    const premises = [...(pins.get(doc.id) ?? []), ...corpusEmbedded(doc)].filter(u =>
      isPremiseKind(u.kind),
    )
    const signature = signatureOf(doc.id)
    if (signature?.endsWith(`/${MISSING_PREMISE_CODE}`))
      missingPremisePinned.push({
        id: doc.id,
        expectedConfirmed: doc.expected.confirmed,
        hasPremise: premises.length > 0,
      })
    if (premises.length === 0) continue
    const slash = signature?.indexOf('/') ?? -1
    rows.push({
      id: doc.id,
      side: typeof doc.side === 'string' ? doc.side : 'unknown',
      expectedConfirmed: doc.expected.confirmed,
      signature,
      rejectedBy: signature && slash >= 0 ? signature.slice(slash + 1) : null,
      premises,
    })
  }
  const groups = { confirmed: newGroup(), rejected: newGroup() }
  for (const r of rows) {
    const g = r.expectedConfirmed ? groups.confirmed : groups.rejected
    g.count++
    g.ids.push(r.id)
    for (const k of new Set(r.premises.map(u => u.kind))) bump(g.byPremiseKind, k)
    for (const s of new Set(r.premises.map(u => u.source))) bump(g.bySource, s)
    bump(g.byRejectedBy, r.expectedConfirmed ? 'confirmed' : (r.rejectedBy ?? 'unpinned'))
  }
  for (const g of Object.values(groups)) {
    g.byPremiseKind = sortRecord(g.byPremiseKind)
    g.bySource = sortRecord(g.bySource)
    g.byRejectedBy = sortRecord(g.byRejectedBy)
  }
  const defaults = rows.filter(r => r.premises.some(u => u.source === 'default_injection'))
  const fps = rows.filter(r => !r.expectedConfirmed)
  return {
    premiseKinds: [...PREMISE_KINDS],
    corpusCases: files.length,
    premiseCases: rows.length,
    unresolvedPinIds: [...pins.entries()]
      .filter(([, u]) => u.some(x => x.kind === 'unresolved'))
      .map(([id]) => id)
      .sort(),
    pinIdsWithoutCorpusCase: [...pins.keys()].filter(id => !corpusIds.has(id)).sort(),
    byExpectedConfirmed: { true: groups.confirmed, false: groups.rejected },
    defaultInjection: {
      helper: DEFAULT_INJECTION_HELPER,
      count: defaults.length,
      tpIds: defaults.filter(r => r.expectedConfirmed).map(r => r.id),
      fpIds: defaults.filter(r => !r.expectedConfirmed).map(r => r.id),
    },
    /** FP pins whose recorded veto is not the missing-premise code: a re-key must keep each veto, not fall back. */
    fpRekeyHazard: {
      fpPinnedOnMissingPremise: fps
        .filter(r => r.rejectedBy === MISSING_PREMISE_CODE)
        .map(r => r.id),
      fpWithoutSignature: fps.filter(r => r.signature === null).map(r => r.id),
      /** Every corpus case (premise-bearing or not) whose pinned veto IS the missing-premise code. */
      corpusPinnedOnMissingPremise: missingPremisePinned,
    },
    cases: rows,
  }
}

interface ProofGtRow {
  readonly caseId: string
  readonly isDecoy: boolean
  readonly vulnClass: string
  readonly oracleId: string
  readonly verdictKind: ProofGtVerdictKind
  readonly confirmed: boolean
  readonly rejectReason: string | null
}

const VERDICT_KINDS: readonly unknown[] = [
  'confirmed',
  'rejected',
  'unreplayable',
] satisfies ProofGtVerdictKind[]

function proofGt(explicit: string | undefined) {
  const path = explicit ?? join(homedir(), 'runs/proof-gt-latest.json')
  if (!existsSync(path)) {
    if (explicit) throw new UsageError(`--proof-gt ${path}: not found`)
    return { status: 'absent' as const, path }
  }
  const doc = readJson(path) as { schema?: unknown; cases?: unknown }
  if (doc?.schema !== PROOF_GT_REPORT_SCHEMA || !Array.isArray(doc.cases))
    throw new UsageError(`${path}: not a ${PROOF_GT_REPORT_SCHEMA} report`)
  const rows = doc.cases.map((c: Partial<ProofGtRow>, i: number): ProofGtRow => {
    const ok =
      typeof c?.caseId === 'string' &&
      typeof c.isDecoy === 'boolean' &&
      typeof c.vulnClass === 'string' &&
      typeof c.oracleId === 'string' &&
      VERDICT_KINDS.includes(c.verdictKind) &&
      typeof c.confirmed === 'boolean' &&
      c.confirmed === (c.verdictKind === 'confirmed') &&
      (c.rejectReason === null || typeof c.rejectReason === 'string')
    if (!ok) throw new UsageError(`${path}: malformed case row ${i}`)
    return c as ProofGtRow
  })
  const byVulnClass: Record<
    string,
    {
      findings: number
      confirmed: number
      decoys: number
      decoyConfirmed: number
      rejectReasons: Record<string, number>
    }
  > = {}
  for (const r of rows) {
    const c = (byVulnClass[r.vulnClass] ??= {
      findings: 0,
      confirmed: 0,
      decoys: 0,
      decoyConfirmed: 0,
      rejectReasons: {},
    })
    if (r.isDecoy) {
      c.decoys++
      if (r.confirmed) c.decoyConfirmed++
    } else {
      c.findings++
      if (r.confirmed) c.confirmed++
    }
    if (r.rejectReason !== null) bump(c.rejectReasons, r.rejectReason)
  }
  for (const c of Object.values(byVulnClass)) c.rejectReasons = sortRecord(c.rejectReasons)
  const decoys = rows.filter(r => r.isDecoy)
  const explicitlyRejected = decoys.filter(r => r.verdictKind === 'rejected')
  const gate = decoyGate(decoys.map(r => r.verdictKind))
  const missing = rows.filter(r => r.rejectReason === MISSING_PREMISE_CODE)
  return {
    status: 'ok' as const,
    path,
    cases: rows.length,
    findings: rows.length - decoys.length,
    missingRolePremise: {
      code: MISSING_PREMISE_CODE,
      findings: missing.filter(r => !r.isDecoy).length,
      decoys: missing.filter(r => r.isDecoy).length,
      byVulnClass: sortRecord(
        missing.reduce<Record<string, number>>((m, r) => (bump(m, r.vulnClass), m), {}),
      ),
    },
    decoys: {
      evaluated: decoys.length,
      explicitlyRejected: explicitlyRejected.length,
      confirmed: decoys.filter(r => r.confirmed).length,
      unreplayable:
        decoys.length - explicitlyRejected.length - decoys.filter(r => r.confirmed).length,
      confirmedIds: decoys
        .filter(r => r.confirmed)
        .map(r => r.caseId)
        .sort(),
    },
    gate,
    byVulnClass: Object.fromEntries(
      Object.entries(byVulnClass).sort((a, b) => a[0].localeCompare(b[0])),
    ),
  }
}

function findFunction(sf: ts.SourceFile, name: string): ts.FunctionDeclaration | null {
  return (
    sf.statements.find(
      (s): s is ts.FunctionDeclaration => ts.isFunctionDeclaration(s) && s.name?.text === name,
    ) ?? null
  )
}

/** `decision: 'UNREVIEWED'` as an object property, or as text the draft writes (YAML line). */
function stampsUnreviewed(fn: ts.Node): boolean {
  let hit = false
  const visit = (n: ts.Node): void => {
    if (
      ts.isPropertyAssignment(n) &&
      propName(n) === 'decision' &&
      ts.isStringLiteralLike(n.initializer)
    )
      hit ||= n.initializer.text === 'UNREVIEWED'
    if (
      ts.isStringLiteralLike(n) ||
      ts.isTemplateHead(n) ||
      ts.isTemplateMiddle(n) ||
      ts.isTemplateTail(n)
    ) {
      const t = n.text
      hit ||= t.includes('decision') && t.includes('UNREVIEWED')
    }
    ts.forEachChild(n, visit)
  }
  visit(fn)
  return hit
}

function lineOf(sf: ts.SourceFile, n: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
}

function offWire() {
  const cli = parseSource(POLICY_CLI)
  const draft = findFunction(cli, 'draftText')
  if (!draft) throw new UsageError(`${POLICY_CLI}: draftText not found (fail closed)`)
  const stamps = stampsUnreviewed(draft)
  const la = parseSource(LEAD_ADMISSION)
  const synth: { fn: string; line: number }[] = []
  const visit = (n: ts.Node, fn: string): void => {
    const here =
      (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name ? n.name.getText(la) : fn
    if (ts.isObjectLiteralExpression(n) && stringProp(n, 'kind') === 'whitebox_guard')
      synth.push({ fn: here, line: lineOf(la, n) })
    ts.forEachChild(n, c => visit(c, here))
  }
  visit(la, '<module>')
  return {
    policyCliDraftStampsUnreviewed: {
      pass: stamps,
      file: 'src/server/app/cli/policy-cli.ts',
      fn: 'draftText',
    },
    leadAdmissionWhiteboxGuardSynthesis: {
      present: synth.length > 0,
      pass: synth.length === 0,
      file: 'src/server/verify/leads/lead-admission.ts',
      sites: synth,
    },
    fpP0Reproduced: !stamps || synth.length > 0,
  }
}

function main(argv: readonly string[]): number {
  let values: { json?: boolean; 'proof-gt'?: string; help?: boolean }
  try {
    ;({ values } = parseArgs({
      args: [...argv],
      options: {
        json: { type: 'boolean' },
        'proof-gt': { type: 'string' },
        help: { type: 'boolean' },
      },
      strict: true,
    }))
  } catch (err) {
    process.stderr.write(`wire-policy-falsifiers: ${(err as Error).message}\n${USAGE}\n`)
    return 2
  }
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  let report
  try {
    report = { schema: SCHEMA, f01: census(), f02: proofGt(values['proof-gt']), f03: offWire() }
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    process.stderr.write(`wire-policy-falsifiers: ${err.message}\n`)
    return 2
  }
  if (values.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
    return 0
  }
  const { f01, f02, f03 } = report
  const t = f01.byExpectedConfirmed.true,
    f = f01.byExpectedConfirmed.false
  const lines = [
    `F0-1 premise cases=${f01.premiseCases}/${f01.corpusCases} tp=${t.count} fp=${f.count} ` +
      `defaultInjection=${f01.defaultInjection.count} (tp=${f01.defaultInjection.tpIds.length} ` +
      `fp=${f01.defaultInjection.fpIds.length})`,
    `  tp byPremiseKind ${JSON.stringify(t.byPremiseKind)}`,
    `  fp byPremiseKind ${JSON.stringify(f.byPremiseKind)}`,
    `  fp byRejectedBy ${JSON.stringify(f.byRejectedBy)}`,
    `  fpPinnedOnMissingPremise=${f01.fpRekeyHazard.fpPinnedOnMissingPremise.length} ` +
      `fpWithoutSignature=${f01.fpRekeyHazard.fpWithoutSignature.length} ` +
      `corpusPinnedOnMissingPremise=${f01.fpRekeyHazard.corpusPinnedOnMissingPremise.length}`,
    f02.status === 'absent'
      ? `F0-2 proof-gt report absent (${f02.path})`
      : `F0-2 decoys explicitlyRejected/evaluated=${f02.decoys.explicitlyRejected}/${f02.decoys.evaluated} ` +
        `confirmed=${f02.decoys.confirmed} gate=${f02.gate.passed ? 'pass' : 'FAIL'} ` +
        `${MISSING_PREMISE_CODE}=${f02.missingRolePremise.findings}`,
    `F0-3 draftStampsUnreviewed=${f03.policyCliDraftStampsUnreviewed.pass} ` +
      `whiteboxGuardSynthesis=${f03.leadAdmissionWhiteboxGuardSynthesis.present} fpP0Reproduced=${f03.fpP0Reproduced}`,
  ]
  process.stdout.write(`${lines.join('\n')}\n`)
  return 0
}

process.exitCode = main(process.argv.slice(2))
