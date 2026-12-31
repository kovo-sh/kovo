/// <reference path="../../../types/js-yaml.d.ts" />
/**
 * A repository's `.github/VULNERABILITY_REPORT.yml` (the form GitHub shows for a private vulnerability report), and the report
 * body GitHub's REST API accepts.
 *
 * The template is untrusted data. It is read only from the pinned intake commit, parsed under the YAML core schema with
 * bounded depth and expansion, and matched against a closed schema. Its text is shown escaped, on one line, and is never an
 * instruction: a template can add sections to a report and ask for more text, and nothing else. A template that does not
 * parse is ignored with a reason, and the export goes on without it.
 */
import { isUtf8 } from 'node:buffer'
import { CORE_SCHEMA, load, YAMLException } from 'js-yaml'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import { TIER2_CITED_BLOB_MAX_BYTES } from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  MAX_COLLECTION_ITEMS,
  MAX_EXPANDED_NODES,
  MAX_YAML_DEPTH,
} from '../../core/compose/compose-parse-limits.ts'
import type { RedactionPolicy } from '../../redact.ts'
import {
  gitRun,
  pinnedEntryAt,
  type PinnedRepo,
} from '../../verify/policy-corroboration/intake-pin.ts'
import { inline } from './report-export-markdown.ts'

// --- Parsing --------------------------------------------------------------------------------------

const text = z.string().trim()
const label = text.min(1)
const validations = z
  .object({
    required: z.boolean().nullish(),
    min_length: z.number().int().nonnegative().nullish(),
  })
  .nullish()
const field = { id: label.nullish(), validations }
const described = { label, description: text.nullish() }

/** GitHub's form elements. Keys Kovo has no use for (`placeholder`, `render`) are dropped; an unknown `type` is refused. */
const formElement = z.discriminatedUnion('type', [
  z.object({ type: z.literal('markdown') }),
  z.object({ type: z.literal('textarea'), ...field, attributes: z.object(described) }),
  z.object({ type: z.literal('input'), ...field, attributes: z.object(described) }),
  z.object({
    type: z.literal('dropdown'),
    ...field,
    attributes: z.object({
      ...described,
      options: z.array(label).min(1),
      multiple: z.boolean().nullish(),
    }),
  }),
  z.object({
    type: z.literal('checkboxes'),
    id: label.nullish(),
    attributes: z.object({
      ...described,
      options: z.array(z.object({ label, required: z.boolean().nullish() })).min(1),
    }),
  }),
])
const formTemplate = z.object({ body: z.array(formElement).min(1) })

interface PvrFieldBase {
  /** The element's `id`, else `#<position in the form>`. */
  readonly key: string
  readonly label: string
  readonly description: string
}

/** One section a reporter fills in. Every string is the repository's own, unescaped. */
export type PvrField = PvrFieldBase &
  (
    | { readonly kind: 'text'; readonly required: boolean; readonly minLength: number }
    | {
        readonly kind: 'dropdown'
        readonly required: boolean
        readonly multiple: boolean
        readonly options: readonly string[]
      }
    | {
        readonly kind: 'checkboxes'
        readonly options: readonly { readonly label: string; readonly required: boolean }[]
      }
  )

export interface ParsedPvrTemplate {
  readonly fields: readonly PvrField[]
}

export type PvrTemplateInvalidReason =
  | 'git_fault'
  | 'not_a_regular_file'
  | 'blob_over_ceiling'
  | 'not_utf8_text'
  | 'yaml_syntax'
  | 'yaml_expansion_over_ceiling'
  | 'not_a_form_template'
  | 'duplicate_field_id'

export type PvrTemplateParse =
  | { readonly kind: 'parsed'; readonly template: ParsedPvrTemplate }
  | { readonly kind: 'invalid'; readonly reason: PvrTemplateInvalidReason }

/**
 * Whether the loaded tree is small enough to walk. js-yaml shares an alias target by reference, so each visit is charged:
 * a few lines of nested aliases run out of budget here instead of in a renderer.
 */
function isWithinYamlCeilings(root: unknown): boolean {
  // kovo-cap: physical:YAML_ALIAS_DOS_GUARD — an over-ceiling document is refused, never cut
  const left = { nodes: MAX_EXPANDED_NODES, chars: TIER2_CITED_BLOB_MAX_BYTES }
  const fits = (value: unknown, depth: number): boolean => {
    left.nodes -= 1
    if (typeof value === 'string') left.chars -= value.length
    if (left.nodes < 0 || left.chars < 0) return false
    if (value === null || typeof value !== 'object') return true
    const children = Object.values(value)
    return (
      depth < MAX_YAML_DEPTH &&
      children.length <= MAX_COLLECTION_ITEMS &&
      children.every(child => fits(child, depth + 1))
    )
  }
  return fits(root, 0)
}

function fieldOf(element: z.output<typeof formElement>, position: number): PvrField | null {
  if (element.type === 'markdown') return null
  const { attributes } = element
  const base = {
    key: element.id ?? `#${position}`,
    label: attributes.label,
    description: attributes.description ?? '',
  }
  switch (element.type) {
    case 'textarea':
    case 'input':
      return {
        ...base,
        kind: 'text',
        required: element.validations?.required ?? false,
        minLength: element.validations?.min_length ?? 0,
      }
    case 'dropdown':
      return {
        ...base,
        kind: 'dropdown',
        required: element.validations?.required ?? false,
        multiple: element.attributes.multiple ?? false,
        options: element.attributes.options,
      }
    case 'checkboxes':
      return {
        ...base,
        kind: 'checkboxes',
        options: element.attributes.options.map(o => ({
          label: o.label,
          required: o.required ?? false,
        })),
      }
    default:
      return assertNever(element, 'PVR form element')
  }
}

export function parsePvrTemplate(yamlText: string): PvrTemplateParse {
  const invalid = (reason: PvrTemplateInvalidReason): PvrTemplateParse => ({
    kind: 'invalid',
    reason,
  })
  let root: unknown
  try {
    // js-yaml counts scalar leaves as a level; MAX_YAML_DEPTH bounds collections.
    root = load(yamlText, { schema: CORE_SCHEMA, maxDepth: MAX_YAML_DEPTH + 1 })
  } catch (error) {
    if (error instanceof YAMLException) return invalid('yaml_syntax')
    throw error
  }
  if (!isWithinYamlCeilings(root)) return invalid('yaml_expansion_over_ceiling')
  const form = formTemplate.safeParse(root)
  if (!form.success) return invalid('not_a_form_template')
  const fields = form.data.body.map((e, i) => fieldOf(e, i + 1)).filter(f => f !== null)
  if (new Set(fields.map(f => f.key)).size !== fields.length) return invalid('duplicate_field_id')
  return { kind: 'parsed', template: { fields } }
}

// --- Loading from the pinned commit ---------------------------------------------------------------

/** The checkout an export reads committed files from, if the run still has one. */
export type RepoPinContext =
  | { readonly kind: 'pinned'; readonly repo: PinnedRepo }
  | { readonly kind: 'unpinned'; readonly reason: string }

export type PvrTemplateLoadResult =
  | {
      readonly kind: 'present'
      readonly path: string
      readonly commitSha: string
      readonly template: ParsedPvrTemplate
    }
  | { readonly kind: 'absent' }
  | {
      readonly kind: 'invalid_ignored'
      readonly path: string
      readonly reason: PvrTemplateInvalidReason
    }

const TEMPLATE_PATH = '.github/VULNERABILITY_REPORT'

type TemplateRead =
  | { readonly kind: 'read'; readonly yamlText: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'invalid'; readonly reason: PvrTemplateInvalidReason }

/** The committed blob at `path`: never the working tree, and never what a symlink points at. */
function readTemplate(repo: PinnedRepo, path: string): TemplateRead {
  const { gitDir, intakeHeadSha } = repo
  const git = (...args: string[]): Buffer => gitRun(['--git-dir', gitDir, ...args])
  try {
    if (pinnedEntryAt(repo, path)?.kind !== 'blob')
      return git('ls-tree', '-z', intakeHeadSha, '--', path).length === 0
        ? { kind: 'absent' }
        : { kind: 'invalid', reason: 'not_a_regular_file' }
    const bytes = git('show', '--no-textconv', `${intakeHeadSha}:${path}`)
    return isUtf8(bytes) && !bytes.includes(0)
      ? { kind: 'read', yamlText: bytes.toString('utf8') }
      : { kind: 'invalid', reason: 'not_utf8_text' }
  } catch (error) {
    const isOver = (error as NodeJS.ErrnoException).code === 'ENOBUFS'
    const reason = isOver ? 'blob_over_ceiling' : 'git_fault'
    return { kind: 'invalid', reason }
  }
}

export function loadPvrTemplate(pin: RepoPinContext): PvrTemplateLoadResult {
  if (pin.kind === 'unpinned') return { kind: 'absent' }
  // The two spellings GitHub reads; the first one committed is the template.
  for (const path of [`${TEMPLATE_PATH}.yml`, `${TEMPLATE_PATH}.yaml`]) {
    const blob = readTemplate(pin.repo, path)
    if (blob.kind === 'absent') continue
    const parsed = blob.kind === 'read' ? parsePvrTemplate(blob.yamlText) : blob
    return parsed.kind === 'invalid'
      ? { kind: 'invalid_ignored', path, reason: parsed.reason }
      : { kind: 'present', path, commitSha: pin.repo.intakeHeadSha, template: parsed.template }
  }
  return { kind: 'absent' }
}

// --- Rendering ------------------------------------------------------------------------------------

// @syntactic-regex: lexer `\p{Cf}` — Unicode format characters: bidirectional overrides, zero-width and tag characters
const INVISIBLE = /\p{Cf}+/gu
// @syntactic-regex: lexer `\p{Cc}` — control characters
const CONTROL = /\p{Cc}+/gu

/** The repository's text as a reader sees it: nothing hidden, no line of its own. */
const visible = (raw: string): string => raw.replace(CONTROL, ' ').replace(INVISIBLE, '').trim()

/** The same as inert Markdown: no markup, and nothing GitHub turns into a link or a mention by itself. */
export const plain = (raw: string, policy: RedactionPolicy): string =>
  inline(visible(raw), policy)
    .replaceAll('://', '&#58;//')
    .replaceAll('www.', 'www&#46;')
    .replaceAll('@', '@\u200b')

/**
 * The template for a model prompt: one JSON document inside its own tag. No `<` of the repository's survives, so its text
 * cannot close the tag. The prompt states `UNTRUSTED_DATA_RULE` beside it.
 */
export function pvrTemplatePromptBlock({ fields }: ParsedPvrTemplate): string {
  const json = JSON.stringify(
    fields,
    (_, value: unknown) => (typeof value === 'string' ? visible(value) : value),
    2,
  )
  return `<untrusted_pvr_template>\n${json.replaceAll('<', '\\u003c')}\n</untrusted_pvr_template>`
}

export interface PvrUnmetField {
  readonly key: string
  readonly reason: 'missing_required' | 'below_min_length' | 'option_not_declared'
}

export interface RenderedPvrForm {
  /** One `### <label>` section per filled or required field, in the form's order. */
  readonly markdown: string
  /** Statements only a person can make, always unchecked. */
  readonly checklist: readonly string[]
  /** What GitHub would refuse. Any entry sets `pvrFormIncomplete` in `disclosure-target.json`. */
  readonly unmet: readonly PvrUnmetField[]
}

interface FieldBody {
  readonly body: string
  readonly unmet: PvrUnmetField['reason'] | null
}

/** One field's section, or `null` for an optional field without a value. */
function fieldBody(
  form: Exclude<PvrField, { kind: 'checkboxes' }>,
  value: string,
  policy: RedactionPolicy,
): FieldBody | null {
  if (value === '' && !form.required) return null
  switch (form.kind) {
    case 'text': {
      if (value === '')
        return { body: '[HUMAN REVIEW: fill in this section]', unmet: 'missing_required' }
      if ([...value].length >= form.minLength) return { body: value, unmet: null }
      const note = `[HUMAN REVIEW: this section needs at least ${form.minLength} characters]`
      return { body: `${value}\n\n${note}`, unmet: 'below_min_length' }
    }
    case 'dropdown': {
      const chosen = form.multiple ? value.split('\n').map(line => line.trim()) : [value]
      if (chosen.every(option => form.options.includes(option)))
        return { body: chosen.map(option => plain(option, policy)).join(', '), unmet: null }
      const options = form.options.map(option => plain(option, policy)).join(', ')
      return {
        body: `[HUMAN REVIEW: select one of ${options}]`,
        unmet: value === '' ? 'missing_required' : 'option_not_declared',
      }
    }
    default:
      return assertNever(form, 'PvrField')
  }
}

/**
 * The write-up in the repository's own form. `values` holds Kovo's Markdown (already redacted) by field key; for a
 * multiple-choice dropdown, one option per line. A choice the form does not declare is never shown as chosen.
 */
export function renderPvrForm(
  template: ParsedPvrTemplate,
  values: ReadonlyMap<string, string>,
  policy: RedactionPolicy,
): RenderedPvrForm {
  const sections: string[] = []
  const checklist: string[] = []
  const unmet: PvrUnmetField[] = []
  for (const form of template.fields) {
    if (form.kind === 'checkboxes') {
      const mark = (required: boolean): string => (required ? ' (required)' : '')
      for (const option of form.options)
        checklist.push(
          `- [ ] ${plain(form.label, policy)}: ${plain(option.label, policy)}${mark(option.required)}`,
        )
      continue
    }
    const shown = fieldBody(form, (values.get(form.key) ?? '').trim(), policy)
    if (shown === null) continue
    sections.push(`### ${plain(form.label, policy)}\n\n${shown.body}`)
    if (shown.unmet !== null) unmet.push({ key: form.key, reason: shown.unmet })
  }
  return { markdown: sections.join('\n\n'), checklist, unmet }
}

// --- The REST report body -------------------------------------------------------------------------

// kovo-cap: physical:GITHUB_PVR_PLATFORM_LIMIT — GitHub answers 422 to a longer `summary`
const GITHUB_PVR_SUMMARY_MAX_CHARS = 1024
// kovo-cap: physical:GITHUB_PVR_PLATFORM_LIMIT — GitHub answers 422 to a longer `description`
const GITHUB_PVR_DESCRIPTION_MAX_CHARS = 65_536
const CLIP_MARK = '… [truncated]'

/** GitHub refuses a report with both a vector and a severity, so a report states one of them or neither. */
export type GhsaRating =
  | { readonly kind: 'vector'; readonly cvssVector: string }
  | { readonly kind: 'severity'; readonly severity: 'high' | 'critical' }
  /** The repository's committed policy, verified by the host, asks reporters not to score. */
  | { readonly kind: 'omitted_by_policy' }

export interface GhsaReportInput {
  readonly summary: string
  readonly description: string
  readonly rating: GhsaRating
  readonly cweIds: readonly string[]
  readonly packageName: string
}

export interface GhsaReport {
  readonly summary: string
  readonly description: string
  readonly cvss_vector_string?: string
  readonly severity?: 'high' | 'critical'
  readonly cwe_ids: readonly string[]
  readonly vulnerabilities: readonly {
    readonly package: { readonly ecosystem: 'other'; readonly name: string }
    readonly vulnerable_version_range: null
    readonly patched_versions: null
  }[]
}

/** A text GitHub's limit cut. The caller records it beside the bundle. */
export interface GhsaClip {
  readonly field: 'summary' | 'description'
  readonly originalChars: number
  readonly maxChars: number
}

export type GhsaReportBuild =
  | { readonly kind: 'built'; readonly report: GhsaReport; readonly clips: readonly GhsaClip[] }
  | { readonly kind: 'refused'; readonly reason: 'empty_summary' | 'empty_description' }

// @syntactic-regex: wire-grammar CWE identifier `CWE-<digits>`
const CWE_ID = /^CWE-0*([1-9]\d*)$/i

const canonicalCwes = (raw: readonly string[]): string[] => [
  ...new Set(
    raw.flatMap(id => {
      const digits = CWE_ID.exec(id.trim())?.[1]
      return digits === undefined ? [] : [`CWE-${digits}`]
    }),
  ),
]

function ratingFields(rating: GhsaRating): Pick<GhsaReport, 'cvss_vector_string' | 'severity'> {
  switch (rating.kind) {
    case 'vector':
      return { cvss_vector_string: rating.cvssVector }
    case 'severity':
      return { severity: rating.severity }
    case 'omitted_by_policy':
      return {}
    default:
      return assertNever(rating, 'GhsaRating')
  }
}

/** The `ghsa-advisory.json` body. Redact the texts first: a cut could leave half a secret nothing recognizes. */
export function buildGhsaReport(input: GhsaReportInput): GhsaReportBuild {
  const clips: GhsaClip[] = []
  const fit = (name: GhsaClip['field'], value: string, maxChars: number): string => {
    if (value.length <= maxChars) return value
    clips.push({ field: name, originalChars: value.length, maxChars })
    // `toWellFormed` mends a surrogate pair the cut went through.
    return value.slice(0, maxChars - CLIP_MARK.length).toWellFormed() + CLIP_MARK
  }
  const summary = visible(input.summary)
  const description = input.description.trim()
  if (summary === '') return { kind: 'refused', reason: 'empty_summary' }
  if (description === '') return { kind: 'refused', reason: 'empty_description' }
  return {
    kind: 'built',
    report: {
      summary: fit('summary', summary, GITHUB_PVR_SUMMARY_MAX_CHARS),
      description: fit('description', description, GITHUB_PVR_DESCRIPTION_MAX_CHARS),
      ...ratingFields(input.rating),
      cwe_ids: canonicalCwes(input.cweIds),
      vulnerabilities: [
        {
          package: { ecosystem: 'other', name: input.packageName },
          vulnerable_version_range: null,
          patched_versions: null,
        },
      ],
    },
    clips,
  }
}
