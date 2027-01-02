/**
 * Human-review-only GitHub Private Vulnerability Reporting (PVR) advisory bundle exporter.
 *
 * Writes ONE local directory per root cause (`AdvisoryCluster`, `advisory-cluster.ts`):
 *
 *   - `ghsa-advisory.json`     — GitHub PVR report body (summary, description, severity | cvss_vector_string, cwe_ids)
 *   - `advisory.md`            — the same report for the reviewer, with the duplicate check and a sign-off checklist
 *   - `remediation.patch`      — the Gate-6 patch proposal diff (empty when no proposal exists)
 *   - `reproducer.mjs`         — dry-run-by-default replay plan, one scenario per finding (credentials never embedded)
 *   - `disclosure-target.json` — `autoSubmitted: false`, `reviewStatus: 'PENDING_HUMAN_SIGNOFF'`, Gate-6 + dedupe status
 *
 * There is no submission path: this module performs zero network I/O. Every text is redacted under the run's fail-closed
 * policy and then blinded (accounts by role, lab origins by a reserved name). The rendered files must pass
 * `assertAdvisoryBundleLeakFree` before the first directory is made: one violation and nothing is written. Each export emits
 * `advisory.bundle.exported`, which `listExportedAdvisoryBundles` (`kovo advisory list`) projects back.
 */
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  constants,
  fchmodSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { z } from 'zod'
import { dynamicRetestVerdicts, patchProposalStatuses } from '../../../domain.ts'
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import { cvssV31Severity } from '../../../shared/cvss-v31.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { isGate6CertifiedPatch, type Gate6AdvisoryExportResult } from '../../execution.ts'
import { exportablePatchDiff, zdrAltersPatchCode } from '../../remediation/patch-code-redaction.ts'
import { hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import type { PatchProposal, Store } from '../../store.ts'
import {
  blindedText,
  type AdvisoryCluster,
  type AdvisoryMember,
  type AdvisoryRun,
} from './advisory-cluster.ts'
import { assertAdvisoryBundleLeakFree } from './advisory-leak-gate.ts'
import {
  buildGhsaReport,
  loadPvrTemplate,
  plain,
  renderPvrForm,
  type GhsaRating,
  type PvrField,
  type RenderedPvrForm,
  type RepoPinContext,
} from './advisory-pvr.ts'
import { codeSpan } from './report-export-markdown.ts'
import { redactDeep } from './sarif-export-redact.ts'

export const ADVISORY_BUNDLE_EXPORTED_EVENT = 'advisory.bundle.exported'
export const ADVISORY_REVIEW_STATUS = 'PENDING_HUMAN_SIGNOFF'
export const ADVISORY_LOCAL_CUSTODY = Object.freeze({ autoSubmitted: false })
export const ADVISORY_BUNDLE_FILES = [
  'ghsa-advisory.json',
  'advisory.md',
  'remediation.patch',
  'reproducer.mjs',
  'disclosure-target.json',
] as const
/** Physical ceiling on an operator-supplied OSV/GHSA records file (offline dedupe input). */
export const MAX_KNOWN_ADVISORIES_FILE_BYTES = 16 * 1024 * 1024

/** One operator-supplied OSV or GHSA record, normalized for the offline duplicate check. */
export interface KnownAdvisoryRecord {
  id: string
  aliases: string[]
  packages: string[]
  cweIds: string[]
}
export interface AdvisoryDuplicateMatch {
  id: string
  aliases: string[]
  matchedPackages: string[]
  matchedCweIds: string[]
}
const bundleSummarySchema = z.object({
  bundleId: z.string().min(1),
  runId: z.string().min(1),
  /** Every finding the report covers, highest score first. */
  members: z
    .array(z.object({ tier: z.enum(['proved', 'live_verified']), id: z.string().min(1) }))
    .min(1),
  title: z.string().min(1),
  cvssScore: z.number().min(0).max(10),
  severity: z.enum(['high', 'critical']),
  bundleDir: z.string().min(1),
  files: z.array(z.string()).readonly(),
  gate6Certified: z.boolean(),
  dynamicRetestVerdict: z.enum(dynamicRetestVerdicts).nullable(),
  patchStatus: z.enum(patchProposalStatuses).nullable(),
  dedupeStatus: z.enum(['not_checked', 'no_known_duplicate', 'possible_duplicate']),
  duplicateIds: z.array(z.string()),
  /** The repository's own form has fields only a person can fill in. */
  pvrFormIncomplete: z.boolean(),
  autoSubmitted: z.literal(false),
  reviewStatus: z.literal(ADVISORY_REVIEW_STATUS),
})
export type AdvisoryBundleSummary = Readonly<z.output<typeof bundleSummarySchema>>

export interface ExportAdvisoryBundleInput {
  readonly run: AdvisoryRun
  readonly cluster: AdvisoryCluster
  /** The latest Gate-6 patch proposal and the member it was made for; `null` exports an uncertified bundle. */
  readonly patch: { readonly proposal: PatchProposal; readonly findingId: string } | null
  /** The commit the repository's report template is read at. */
  readonly pin: RepoPinContext
  readonly outDir: string
  readonly knownAdvisories?: readonly KnownAdvisoryRecord[]
  readonly now?: () => number
}

const normalizeCwe = (raw: unknown): string | null => {
  const digits = String(raw ?? '')
    .trim()
    .toUpperCase()
    .replace('CWE-', '')
  return digits && Number.isInteger(Number(digits)) ? `CWE-${Number(digits)}` : null
}
const normalizePackage = (raw: unknown): string | null => {
  const name = String(raw ?? '')
    .trim()
    .toLowerCase()
  return name ? name : null
}
const strings = (raw: unknown): unknown[] => (Array.isArray(raw) ? raw : [])
const record = (raw: unknown): Record<string, unknown> =>
  raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {}
const uniq = (values: Iterable<string | null>): string[] => [
  ...new Set([...values].filter((v): v is string => Boolean(v))),
]

/** Normalize OSV (`id`/`aliases`/`affected[].package`/`database_specific.cwe_ids`) and GHSA REST records. */
export function normalizeKnownAdvisories(raw: unknown): KnownAdvisoryRecord[] {
  const top = record(raw)
  const items = Array.isArray(raw) ? raw : strings(top.vulns ?? top.advisories)
  const out: KnownAdvisoryRecord[] = []
  for (const item of items) {
    const r = record(item)
    const id = String(r.id ?? r.ghsa_id ?? '').trim()
    if (!id) continue
    const aliases = uniq(
      [...strings(r.aliases), r.cve_id, ...strings(r.identifiers).map(i => record(i).value)].map(
        a => (typeof a === 'string' && a.trim() ? a.trim() : null),
      ),
    )
    const packages = uniq([
      ...strings(r.affected).map(a => normalizePackage(record(record(a).package).name)),
      ...strings(r.vulnerabilities).map(v => normalizePackage(record(record(v).package).name)),
    ])
    const cweIds = uniq([
      ...strings(record(r.database_specific).cwe_ids).map(normalizeCwe),
      ...strings(r.cwes).map(c => normalizeCwe(record(c).cwe_id)),
      ...strings(r.cwe_ids).map(normalizeCwe),
    ])
    out.push({ id, aliases, packages, cweIds })
  }
  return out
}

/** Read + normalize an operator-supplied OSV/GHSA JSON file (bounded by `MAX_KNOWN_ADVISORIES_FILE_BYTES`). */
export function loadKnownAdvisoriesFile(path: string): KnownAdvisoryRecord[] {
  const abs = resolve(path)
  const st = statSync(abs)
  if (!st.isFile()) throw new Error('--known-advisories must point at a regular JSON file.')
  if (st.size > MAX_KNOWN_ADVISORIES_FILE_BYTES) {
    throw new Error(`--known-advisories file exceeds ${MAX_KNOWN_ADVISORIES_FILE_BYTES} bytes.`)
  }
  return normalizeKnownAdvisories(JSON.parse(readFileSync(abs, 'utf8')))
}

/** Offline duplicate check: a known record that shares an affected package AND a CWE is a possible duplicate. */
export function findDuplicateAdvisories(
  candidate: { packages: readonly string[]; cweIds: readonly string[] },
  known: readonly KnownAdvisoryRecord[],
): AdvisoryDuplicateMatch[] {
  const pkgs = new Set(uniq(candidate.packages.map(normalizePackage)))
  const cwes = new Set(uniq(candidate.cweIds.map(normalizeCwe)))
  const matches: AdvisoryDuplicateMatch[] = []
  for (const rec of known) {
    const matchedPackages = rec.packages.filter(p => pkgs.has(p))
    const matchedCweIds = rec.cweIds.filter(c => cwes.has(c))
    if (matchedPackages.length && matchedCweIds.length)
      matches.push({ id: rec.id, aliases: rec.aliases, matchedPackages, matchedCweIds })
  }
  return matches
}

/** One finding's replay steps (blinded and redacted; sensitive headers dropped; credentials never embedded). */
export interface ReproducerScenario {
  readonly id: string
  readonly title: string
  readonly specKind: string
  readonly steps: readonly {
    readonly id: string
    readonly role: string
    readonly description: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona?: string
    readonly expectedStatus?: unknown
    readonly headers: Readonly<Record<string, string>>
    readonly jsonBody?: unknown
    readonly textBody?: string
  }[]
}

/**
 * Dry-run-by-default replay script; `--execute --origin <url>` replays only against an origin the human names
 * explicitly (no recorded origin is in the file) and refuses any step resolving off that origin.
 */
export function buildReproducerScript(
  bundleId: string,
  plan: {
    /** The accounts the steps use, by the role each needs. */
    readonly accounts: readonly { readonly account: string; readonly role: string }[]
    readonly scenarios: readonly ReproducerScenario[]
  },
): string {
  return [
    '#!/usr/bin/env node',
    `// Kovo advisory reproducer for ${bundleId} — HUMAN REVIEW ONLY. Generated locally; nothing was sent upstream.`,
    '// Default: dry run (prints the replay plan). To replay against a target you are authorized to test:',
    '//   node reproducer.mjs --execute --origin <authorized-origin>',
    '// Account credentials are never embedded. Supply each account credential header via env',
    '//   KOVO_REPRO_PERSONA_<ACCOUNT> = "<Header-Name>=<value>"  (for example KOVO_REPRO_PERSONA_ACTOR_1)',
    '// https://target.example in a header or body stands for the tested app and becomes --origin.',
    `const PLAN = ${JSON.stringify(plan, null, 2)}`,
    'const argv = process.argv.slice(2)',
    "const execute = argv.includes('--execute')",
    "const originAt = argv.indexOf('--origin')",
    'const origin = originAt >= 0 ? argv[originAt + 1] : undefined',
    'function personaHeaders(account) {',
    '  if (!account) return {}',
    '  const { env } = process',
    "  const raw = env['KOVO_REPRO_PERSONA_' + account]",
    "  const at = raw ? raw.indexOf('=') : -1",
    '  return at > 0 ? { [raw.substring(0, at).trim()]: raw.substring(at + 1).trim() } : {}',
    '}',
    "if (execute && !origin) throw new Error('Pass --origin <authorized-origin> to replay (no implicit target).')",
    'const pinned = execute ? new URL(origin).origin : null',
    "const live = text => text.replaceAll('https://target.example', pinned)",
    "for (const { account, role } of PLAN.accounts) console.log('# ' + account + ': ' + role)",
    'for (const scenario of PLAN.scenarios) {',
    "  console.log('# ' + scenario.id + ' ' + scenario.title)",
    "  if (!scenario.steps.length) console.log('No HTTP replay plan (' + scenario.specKind + '); see advisory.md.')",
    '  for (const step of scenario.steps) {',
    "    const line = step.role + ' ' + step.method + ' ' + step.pathAndQuery + (step.persona ? ' as ' + step.persona : '')",
    "    if (!execute) { console.log('[plan] ' + line + ' expect ' + JSON.stringify(step.expectedStatus ?? 'any')); continue }",
    '    const headers = JSON.parse(live(JSON.stringify(step.headers)))',
    "    const init = { method: step.method, headers: { ...headers, ...personaHeaders(step.persona) }, redirect: 'manual' }",
    '    if (step.jsonBody !== undefined) {',
    '      init.body = live(JSON.stringify(step.jsonBody))',
    "      init.headers['content-type'] = 'application/json'",
    '    }',
    '    else if (step.textBody !== undefined) init.body = live(step.textBody)',
    '    const url = new URL(live(step.pathAndQuery), pinned)',
    "    if (url.origin !== pinned) throw new Error('Step ' + step.id + ' leaves the pinned --origin; refusing to replay.')",
    '    const res = await fetch(url, init)',
    "    console.log('[' + res.status + '] ' + line)",
    '  }',
    '}',
    "if (!execute) console.log('Dry run only.')",
    '',
  ].join('\n')
}

/** Every string of `value`, keys included, as a bundle may hold it. */
function blindedDeep(run: AdvisoryRun, value: unknown): unknown {
  if (typeof value === 'string') return blindedText(run, value)
  if (Array.isArray(value)) return value.map(item => blindedDeep(run, item))
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [blindedText(run, key), blindedDeep(run, item)]),
  )
}

/** The neutral name of the account a step is sent as; `undefined`: nobody is signed in. */
function accountOf({ blinding }: AdvisoryRun, handle: string | undefined): string | undefined {
  const name = handle?.trim() ?? ''
  if (isUnauthenticatedPersonaId(name)) return undefined
  return blinding.actors.find(a => a.handle === name)?.slot ?? 'ACTOR_UNLISTED'
}

function scenarioOf(run: AdvisoryRun, member: AdvisoryMember, id: string): ReproducerScenario {
  const title = blindedText(run, member.title)
  const spec = member.tier === 'proved' ? member.replay : null
  if (spec?.kind !== 'http_chain') return { id, title, specKind: spec?.kind ?? 'none', steps: [] }
  const steps = spec.steps.map(({ request, ...step }) => {
    const persona = accountOf(run, request.persona)
    // `Host` names the lab; a client sets its own from --origin.
    const headers = Object.entries(request.headers ?? {}).filter(
      ([name]) => !isSensitiveHttpHeaderName(name) && name.toLowerCase() !== 'host',
    )
    return {
      ...{ id: step.id, role: step.role, description: step.description },
      ...{ method: request.method, pathAndQuery: request.pathAndQuery },
      ...(persona === undefined ? {} : { persona }),
      ...(step.expectedStatus === undefined ? {} : { expectedStatus: step.expectedStatus }),
      headers: Object.fromEntries(headers),
      ...(request.jsonBody === undefined ? {} : { jsonBody: request.jsonBody }),
      ...(request.textBody === undefined ? {} : { textBody: request.textBody }),
    }
  })
  // Structured leaves are redacted before serialization, so the script stays valid JavaScript.
  const shown = blindedDeep(run, redactDeep(steps, run.policy)) as ReproducerScenario['steps']
  return { id, title, specKind: spec.kind, steps: shown }
}

// --- The report's text ----------------------------------------------------------------------------

/** Untrusted or model text as paragraphs of inert Markdown. */
const prose = (run: AdvisoryRun, text: string): string =>
  blindedText(run, text)
    // @syntactic-regex: lexer CommonMark §4.8 — a blank line between paragraphs
    .split(/\n\s*\n/)
    .map(paragraph => plain(paragraph, run.policy))
    .filter(Boolean)
    .join('\n\n')

const inlineCode = (run: AdvisoryRun, text: string): string =>
  codeSpan(blindedText(run, text), run.policy)

interface ReportText {
  readonly title: string
  readonly rootCause: string
  readonly impact: string
  readonly fix: string
}

function reportTextOf(run: AdvisoryRun, { writeUp, members }: AdvisoryCluster): ReportText {
  if (writeUp !== null) return { ...writeUp, title: blindedText(run, writeUp.title) }
  const distinct = (texts: readonly (string | null)[]): string => uniq(texts).join('\n\n')
  return {
    title: blindedText(run, members[0].title),
    rootCause: distinct(members.map(m => m.reason)),
    impact: distinct(members.map(m => m.impact)),
    fix: distinct(members.map(m => m.fix)),
  }
}

function endpointLines(run: AdvisoryRun, { members }: AdvisoryCluster): string[] {
  return members.map((m, i) => {
    const how =
      m.tier === 'proved'
        ? 'confirmed by replayed requests'
        : 'seen on the running app and checked against the source, not confirmed by replay'
    const at =
      m.endpoint === null
        ? plain(blindedText(run, m.title), run.policy)
        : inlineCode(run, m.endpoint)
    return `- S${i + 1}: ${at} (CVSS ${m.score.toFixed(1)}; ${how})`
  })
}

function codeLines(run: AdvisoryRun, { members, sharedCode }: AdvisoryCluster): string[] {
  const at = (path: string, start: number, end: number): string =>
    inlineCode(run, `${path}:${start}-${end}`)
  const cited = members.flatMap(m => m.locations.map(l => at(l.file, l.startLine, l.endLine)))
  const shared = sharedCode && at(sharedCode.path, sharedCode.startLine, sharedCode.endLine)
  return [
    ...(shared === null ? [] : [`- ${shared} (the defect)`]),
    ...uniq(cited.filter(l => l !== shared)).map(l => `- ${l}`),
  ]
}

function reproductionLines(run: AdvisoryRun, { members }: AdvisoryCluster): string[] {
  const scripts = members.flatMap((m, i) => {
    if (m.tier === 'proved') return []
    if (m.script === null) return [`S${i + 1}: no complete request record.`]
    // A fence longer than any run of backticks inside it.
    const script = blindedText(run, m.script)
    // @syntactic-regex: lexer CommonMark §4.5 — runs of backticks
    const longest = Math.max(2, ...[...script.matchAll(/`+/g)].map(([ticks]) => ticks.length))
    const fence = '`'.repeat(longest + 1)
    return [`S${i + 1}:\n\n${fence}sh\n${script}\n${fence}`]
  })
  return [
    'Run `node reproducer.mjs` to print every recorded request, or add `--execute --origin <origin>` to send them to a ' +
      'deployment you are authorized to test.',
    ...scripts,
  ]
}

const section = (heading: string, body: string): string[] =>
  body === '' ? [] : [`## ${heading}`, '', body, '']

/** What a maintainer reads: the repository's own form first when it has one. */
function maintainerReport(
  run: AdvisoryRun,
  cluster: AdvisoryCluster,
  text: ReportText,
  form: RenderedPvrForm | null,
): string {
  return [
    ...(form === null || form.markdown === '' ? [] : [form.markdown, '']),
    ...section('Root cause', prose(run, text.rootCause)),
    ...section('Impact', prose(run, text.impact)),
    ...section('Affected endpoints', endpointLines(run, cluster).join('\n')),
    ...section('Affected code', codeLines(run, cluster).join('\n')),
    ...section('Reproduction', reproductionLines(run, cluster).join('\n\n')),
    ...section('Suggested fix', prose(run, text.fix)),
  ]
    .join('\n')
    .trim()
}

/** Committed policy text, for the reviewer alone: it changes no status and no score of a finding. */
function policyLines(run: AdvisoryRun, { members, policyNotes }: AdvisoryCluster): string[] {
  const quoted = (path: string, start: number, end: number, quote: string): string =>
    `- ${inlineCode(run, `${path}:${start}-${end}`)}: “${plain(blindedText(run, quote), run.policy)}”`
  return uniq([
    ...members.flatMap(m => {
      const d = m.tier === 'proved' ? m.disclaimer : null
      return d === null ? [] : [quoted(d.path, d.startLine, d.endLine, d.disclaimedBoundaryQuote)]
    }),
    ...policyNotes.map(n => quoted(n.path, n.startLine, n.endLine, n.quote)),
  ])
}

function ratingOf({ members: [top], policyNotes }: AdvisoryCluster): GhsaRating {
  if (policyNotes.some(note => note.asks === 'no_severity')) return { kind: 'omitted_by_policy' }
  // An operator override that re-bands the finding wins over the vector, so the report never contradicts SARIF.
  return top.vector !== null && cvssV31Severity(top.score) === top.band
    ? { kind: 'vector', cvssVector: top.vector }
    : { kind: 'severity', severity: top.band }
}

function writePrivateBundleFile(path: string, content: string): void {
  // A new inode sets the mode on re-export and leaves the previous file intact if a write fails.
  const temp = `${path}.${randomUUID()}.tmp`
  const fd = openSync(
    temp,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
    0o600,
  )
  try {
    try {
      fchmodSync(fd, 0o600)
      writeFileSync(fd, content)
    } finally {
      closeSync(fd)
    }
    renameSync(temp, path)
  } catch (err) {
    rmSync(temp, { force: true })
    throw err
  }
}

/** Build, check and write one bundle. A leak in any rendered text blocks the whole bundle before anything is written. */
export function exportAdvisoryBundle(input: ExportAdvisoryBundleInput): Gate6AdvisoryExportResult {
  const { run, cluster, pin } = input
  const { policy, runId, storage } = run
  const { bundleId, members } = cluster
  const [top] = members
  const patch = input.patch?.proposal ?? null
  const repo = top.repo ?? patch?.repo ?? 'unknown'
  const cweIds = uniq(members.map(m => normalizeCwe(m.cwe)))
  const matches = input.knownAdvisories
    ? findDuplicateAdvisories({ packages: [repo], cweIds }, input.knownAdvisories)
    : null
  const dedupe = {
    status:
      matches === null
        ? ('not_checked' as const)
        : matches.length > 0
          ? ('possible_duplicate' as const)
          : ('no_known_duplicate' as const),
    matches: matches ?? [],
  }
  const text = reportTextOf(run, cluster)
  const template = loadPvrTemplate(pin)
  const form =
    template.kind === 'present'
      ? renderPvrForm(template.template, formValues(run, cluster, template.template.fields), policy)
      : null
  const description = maintainerReport(run, cluster, text, form)
  const rating = ratingOf(cluster)
  const built = buildGhsaReport({
    ...{ summary: blindedText(run, text.title), description, rating },
    ...{ cweIds, packageName: repo },
  })
  if (built.kind === 'refused') return { status: 'skipped', reason: built.reason }
  const gate6 = {
    certified: isGate6CertifiedPatch(patch),
    patchId: patch?.id ?? null,
    patchStatus: patch?.status ?? null,
    dynamicRetestVerdict: patch?.dynamicRetestVerdict ?? null,
    callerCompatibility: patch?.callerCompatibility ?? null,
    /** The one finding the patch was made for and retested on. */
    findingId: input.patch?.findingId ?? null,
  }
  const retested = members.findIndex(m => m.id === gate6.findingId)
  const certification = gate6.certified
    ? `certified: the retest of S${retested + 1} no longer reproduces` +
      (members.length > 1 ? '; the other endpoints were not retested' : '')
    : 'not certified'
  const quotes = policyLines(run, cluster)
  const scenarios = members.map((m, i) => scenarioOf(run, m, `S${i + 1}`))
  const used = new Set(scenarios.flatMap(s => s.steps.map(step => step.persona)))
  const accounts = run.blinding.actors
    .filter(a => used.has(a.slot))
    .map(a => ({ account: a.slot, role: blindedText(run, a.label) }))
  const advisory = [
    `# ${plain(text.title, policy)}`,
    '',
    `> **${ADVISORY_REVIEW_STATUS}** — generated locally by Kovo for human review. Nothing has been submitted upstream`,
    '> (`autoSubmitted: false`). A maintainer-facing report is filed only after a human signs off.',
    '',
    `- Bundle: \`${bundleId}\``,
    `- Repository: ${inlineCode(run, repo)}`,
    `- CVSS v3.1: **${top.score.toFixed(1)} (${top.band})**${top.vector ? ` \`${top.vector}\`` : ''}`,
    ...(rating.kind === 'omitted_by_policy'
      ? ['- The report itself gives no severity: the repository asks reporters not to rate.']
      : []),
    ...(cweIds.length > 0 ? [`- Weakness: ${cweIds.join(', ')}`] : []),
    `- Gate-6 patch certification: ${certification}`,
    '',
    description,
    '',
    ...section('What the repository says about reports and boundaries', quotes.join('\n')),
    ...section(
      'Duplicate check (offline OSV/GHSA)',
      dedupe.status === 'not_checked'
        ? 'Not checked (no known-advisory records supplied).'
        : [
            dedupe.status,
            ...dedupe.matches.map(m => {
              const shared = [...m.matchedPackages, ...m.matchedCweIds].join(', ')
              return `- ${plain(`${m.id} (${shared})`, policy)}`
            }),
          ].join('\n'),
    ),
    '## Reviewer sign-off checklist',
    '',
    '- [ ] Reproduced against an environment you are authorized to test',
    '- [ ] Severity / CVSS vector reviewed',
    ...(members.length > 1 ? ['- [ ] One change fixes every endpoint listed above'] : []),
    '- [ ] Bundle re-checked for secrets and customer data',
    '- [ ] Duplicate check reviewed against the upstream advisory database',
    ...(form?.checklist ?? []),
    "- [ ] Reported manually through the repository's private vulnerability reporting form",
    '',
  ].join('\n')
  const disclosure = {
    schema: 'kovo.advisory.disclosure-target/v2',
    bundleId,
    channel: 'github-private-vulnerability-reporting',
    repository: repo,
    ...ADVISORY_LOCAL_CUSTODY,
    reviewStatus: ADVISORY_REVIEW_STATUS,
    runId,
    members: members.map(m => ({ tier: m.tier, id: m.id, cvssScore: m.score, severity: m.band })),
    gate6,
    dedupe,
    template:
      template.kind === 'present'
        ? { kind: template.kind, path: template.path, commitSha: template.commitSha }
        : template,
    pvrFormIncomplete: form !== null && form.unmet.length > 0,
    unmetFields: form?.unmet ?? [],
    clippedTexts: built.clips,
    files: [...ADVISORY_BUNDLE_FILES],
    generatedAt: new Date((input.now ?? Date.now)()).toISOString(),
  }
  const json = (value: unknown): string =>
    JSON.stringify(blindedDeep(run, redactDeep(value, policy)), null, 2) + '\n'
  const diff = patch ? exportablePatchDiff(patch, policy.secrets) : null
  const isDiffShown = diff !== null && !(policy.zdr && zdrAltersPatchCode(diff, policy.secrets))
  const contents: Record<(typeof ADVISORY_BUNDLE_FILES)[number], string> = {
    // Its texts are redacted already, and a second pass over escaped Markdown would change them.
    'ghsa-advisory.json': JSON.stringify(built.report, null, 2) + '\n',
    'advisory.md': advisory,
    // Code is never prose-redacted; an export-blocked (or, under ZDR, ZDR-altered) diff ships as an empty patch.
    'remediation.patch': isDiffShown ? diff : '',
    'reproducer.mjs': buildReproducerScript(bundleId, { accounts, scenarios }),
    'disclosure-target.json': json(disclosure),
  }
  const logged = {
    ...{ bundleId, runId, title: built.report.summary, cvssScore: top.score, severity: top.band },
    members: members.map(({ tier, id }) => ({ tier, id })),
    files: [...ADVISORY_BUNDLE_FILES],
    gate6Certified: gate6.certified,
    dynamicRetestVerdict: gate6.dynamicRetestVerdict,
    patchStatus: gate6.patchStatus,
    dedupeStatus: dedupe.status,
    duplicateIds: dedupe.matches.map(m => m.id),
    pvrFormIncomplete: disclosure.pvrFormIncomplete,
    ...ADVISORY_LOCAL_CUSTODY,
    reviewStatus: ADVISORY_REVIEW_STATUS,
  } as const
  const gate = assertAdvisoryBundleLeakFree({
    bundleId,
    artifacts: { ...contents, 'cluster-summary': JSON.stringify(logged, null, 2) },
    secrets: policy.secrets,
    canaryMarkers: run.canaryMarkers,
    loginNames: run.loginNames,
    blinding: run.blinding,
  })
  if (gate.status === 'blocked_leak_gate') {
    storage.event(
      runId,
      'advisory.bundle.blocked',
      hiddenText`Advisory bundle ${hideSecrets(bundleId, [])} was not written: the leak gate found private run data in it.`,
      { bundleId, violations: gate.violations },
    )
    return gate
  }
  const bundleDir = join(resolve(input.outDir), bundleId)
  writeBundle(bundleDir, contents)
  const summary: AdvisoryBundleSummary = { ...logged, bundleDir }
  storage.event(
    runId,
    ADVISORY_BUNDLE_EXPORTED_EVENT,
    hiddenText`Advisory bundle ${hideSecrets(bundleId, [])} exported locally for human review (not submitted).`,
    summary,
  )
  return { status: 'exported', bundleId, bundleDir }
}

/** What the model wrote for the form: prose for a text field, the bare option for a choice. */
function formValues(
  run: AdvisoryRun,
  { writeUp }: AdvisoryCluster,
  fields: readonly PvrField[],
): ReadonlyMap<string, string> {
  return new Map(
    fields.flatMap(({ key, kind }) => {
      const value = writeUp?.form[key]
      if (value === undefined) return []
      return [[key, kind === 'text' ? prose(run, value) : value] as const]
    }),
  )
}

function writeBundle(
  bundleDir: string,
  contents: Readonly<Record<(typeof ADVISORY_BUNDLE_FILES)[number], string>>,
): void {
  mkdirSync(bundleDir, { recursive: true, mode: 0o700 })
  const dirFd = openSync(
    bundleDir,
    constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
  )
  try {
    fchmodSync(dirFd, 0o700)
  } finally {
    closeSync(dirFd)
  }
  for (const name of ADVISORY_BUNDLE_FILES) {
    const existing = lstatSync(join(bundleDir, name), { throwIfNoEntry: false })
    if (existing && !existing.isFile()) throw new Error('Advisory output must be a regular file.')
  }
  for (const name of ADVISORY_BUNDLE_FILES)
    writePrivateBundleFile(join(bundleDir, name), contents[name])
}

export interface ExportedAdvisoryBundles {
  readonly bundles: readonly AdvisoryBundleSummary[]
  /** Export records this version cannot read (written before bundles covered several findings). */
  readonly unreadable: number
}

/** Project every `advisory.bundle.exported` event of a run (latest export per bundle wins), paging the event log. */
export function listExportedAdvisoryBundles(
  storage: Store,
  runId: string,
): ExportedAdvisoryBundles {
  const byId = new Map<string, AdvisoryBundleSummary>()
  let unreadable = 0
  let after = 0
  for (;;) {
    const page = storage.eventsAfter(runId, after)
    const last = page.at(-1)
    if (last === undefined) return { bundles: [...byId.values()], unreadable }
    for (const ev of page) {
      if (ev.kind !== ADVISORY_BUNDLE_EXPORTED_EVENT) continue
      const summary = bundleSummarySchema.safeParse(ev.detail)
      if (summary.success) byId.set(summary.data.bundleId, summary.data)
      else unreadable += 1
    }
    after = last.id
  }
}
