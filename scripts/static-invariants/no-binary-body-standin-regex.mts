/**
 * c60-fb45f55456 / c60-035ed8177a: a recorded body the host only hashed is spelled and read in ONE place, the body
 * observation codec (`src/server/core/http/body-observation.ts`: `renderRecordedBody` / `decodeRecordedBody`). Each
 * recorder used to spell its binary stand-in differently and each kernel reader matched at most one spelling, so a
 * digest the reader did not recognise read as observed text naming nothing (an id sent inside an upload credited as a
 * fresh server mint).
 *
 * Flagged in every production `.ts` file under `src/` / `worker/` outside the codec: a regex, string or template
 * literal spelling the stand-in grammar, i.e. one holding `[binary`, or both `sha256:` and `bytes:`. Comments are not
 * read. Producers build a `RecordedBody` and render it through the codec; readers decode through it
 * (`src/server/kernel/support/body-presence.ts`).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const CODEC = 'src/server/core/http/body-observation.ts'
const ROOTS = ['src', 'worker'] as const

/** A literal text that spells the stand-in grammar. */
const spellsStandIn = (text: string): boolean =>
  text.includes('[binary') || (text.includes('sha256:') && text.includes('bytes:'))

/** The literal text of a regex / string / template node (template spans joined), else `null`. */
function literalText(n: ts.Node): string | null {
  if (
    ts.isRegularExpressionLiteral(n) ||
    ts.isStringLiteral(n) ||
    ts.isNoSubstitutionTemplateLiteral(n)
  )
    return n.text
  if (ts.isTemplateExpression(n))
    return [n.head.text, ...n.templateSpans.map(s => s.literal.text)].join('')
  return null
}

function fileHits(sf: ts.SourceFile): { readonly line: number; readonly text: string }[] {
  const out: { line: number; text: string }[] = []
  const visit = (n: ts.Node): void => {
    const text = literalText(n)
    if (text !== null && spellsStandIn(text)) {
      const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
      out.push({ line, text: n.getText(sf) })
      return
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const isProductionTs = (rel: string): boolean =>
  rel.endsWith('.ts') && !rel.endsWith('.d.ts') && !rel.endsWith('.test.ts')

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const root of ROOTS) {
    if (!ctx.exists(root)) continue
    for (const rel of ctx.files(root)) {
      if (!isProductionTs(rel) || ctx.canonical(rel) === CODEC) continue
      const raw = ctx.read(rel)
      if (!spellsStandIn(raw)) continue
      for (const h of fileHits(ctx.sourceFile(rel)))
        out.push(
          `${rel}:${h.line} spells the binary body stand-in grammar outside the codec (${h.text.slice(0, 80)}): ` +
            `render through \`renderRecordedBody\` / read through \`decodeRecordedBody\` (${CODEC}) or the kernel ` +
            'primitive `bodyPresence` / `observedBodyText` (src/server/kernel/support/body-presence.ts)',
        )
    }
  }
  return out
}

const CODEC_FIXTURE = [
  '// @syntactic-regex: wire-grammar',
  'const DIGEST_STANDIN_RE = /\\[binary (?:body )?sha256:([0-9a-f]{64}) bytes:(\\d+)\\]/g',
  'export const render = (h, n) => `[binary sha256:${h} bytes:${n}]`',
  '',
].join('\n')
const CLEAN_READER = [
  "import { decodeRecordedBody } from '../../core/http/body-observation.ts'",
  "import { observedBodyText } from './body-presence.ts'",
  '/** The `[binary sha256:..]` stand-in is read through the codec (comments are not literals). */',
  'export const bodyPlane = text => (text === null ? null : observedBodyText(decodeRecordedBody(text)))',
  "export const pinned = /^sha256:[0-9a-f]{64}$/ // an image digest, never a body stand-in",
  '',
].join('\n')
const VIOLATING_READER = [
  'const OPAQUE_BODY_RE = /^\\[binary sha256:[0-9a-f]{64} bytes:\\d+\\]$/',
  'export const bodyPlane = text => (text === null || OPAQUE_BODY_RE.test(text) ? null : text)',
  '',
].join('\n')
const VIOLATING_PRODUCER = [
  "import { createHash } from 'node:crypto'",
  'export const digestOf = bytes =>',
  "  `[binary body sha256:${createHash('sha256').update(bytes).digest('hex')} bytes:${bytes.length}]`",
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-binary-body-standin-regex',
  description:
    'the binary body stand-in grammar (`[binary ..]`, `sha256:.. bytes:..`) is spelled and matched only in the body observation codec',
  check,
  fixtures: {
    clean: {
      [CODEC]: CODEC_FIXTURE,
      'src/server/kernel/support/tenancy-wire-primitives.ts': CLEAN_READER,
    },
    violating: {
      [CODEC]: CODEC_FIXTURE,
      'src/server/kernel/support/tenancy-wire-primitives.ts': VIOLATING_READER,
      'src/server/engine/live-wire-body.ts': VIOLATING_PRODUCER,
    },
  },
}
