/**
 * Every image the CLI itself builds on, runs or pulls is named with a digest, so nothing the user's Docker already has
 * under a tag can take its place (an older Node under `node:22-bookworm-slim` once stopped every lab with fakes).
 *
 * Read from `packages/cli/{src,assets}`, by position: an `image` property, a const or property named `*IMAGE` /
 * `*IMAGES`, a `FROM` / `COPY --from=` line in a string or a Dockerfile, the image argument of a `pull` / `run` /
 * `create` argument list, and `image:` in YAML. A reference that is only a variable is checked where the variable is
 * set. Kovo's own published images (`ghcr.io/kovo-sh/`) are named by release tag, since a source tree cannot hold the
 * digest of an image built from it; `server-pin.mjs` checks them. Images of the user's lab file are never in these files.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { referencedNames } from '../lib/static-check-file-cache.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOTS = ['packages/cli/src', 'packages/cli/assets']
const SOURCE = /\.m?[jt]s$/
const PINNED = /@sha256:[0-9a-f]{64}$/
const OWN_IMAGE = /^ghcr\.io\/kovo-sh\//
const VARIABLE_ONLY = /^\$\{[^{}]*\}$/
const COMPOSE_DEFAULT = /^\$\{\w+:?-(.*)\}$/
const IMAGE_NAME = /(?:^image|IMAGES?)$/
const FROM_LINE = /^\s*(?:FROM\s+(?:--\S+\s+)*|COPY\s+(?:--\S+\s+)*--from=)(\S+)/
const YAML_IMAGE = /^\s*(?:-\s+)?(?:image|\w*_IMAGE):\s*["']?([^\s"'#]+)/
/** `name:tag` or `name@digest`, as an argument (not `KEY=value`, a flag or a path). */
const IMAGE_SHAPE =
  /^[a-z0-9][a-z0-9._/-]*(?::[0-9]+\/[a-z0-9._/-]+)?(?::\w[\w.-]*)?(?:@sha256:[0-9a-f]+)?$/
/**
 * The flags without a value of the commands that take an image, as Docker documents them: every other flag takes the next
 * word, unless its value is attached (`--name=x`, `-p80:80`).
 */
const RUN_SWITCHES = {
  short: 'diPqt',
  long: new Set(
    `detach disable-content-trust help init interactive no-healthcheck oom-kill-disable privileged publish-all quiet
    read-only rm sig-proxy tty use-api-socket`.split(/\s+/),
  ),
}
const SWITCHES = new Map([
  ['run', RUN_SWITCHES],
  ['create', RUN_SWITCHES],
  ['pull', { short: 'aq', long: new Set(['all-tags', 'disable-content-trust', 'help', 'quiet']) }],
])

function isPinned(ref: string): boolean {
  const fallback = COMPOSE_DEFAULT.exec(ref)?.[1]
  if (fallback !== undefined) return isPinned(fallback)
  return VARIABLE_ONLY.test(ref) || OWN_IMAGE.test(ref) || PINNED.test(ref)
}

/** A word of an argument list: its text, a `...spread` (more flags), or an expression whose text is not known. */
type Word = string | { readonly kind: 'spread' | 'unknown' }

/** Whether this flag takes the next word as its value. */
function takesNext(flag: string, { short, long }: typeof RUN_SWITCHES): boolean {
  if (flag.startsWith('--')) return !flag.includes('=') && !long.has(flag.slice(2))
  // `-it` is two switches; in `-itv a:b` the last letter takes the value, in `-p80:80` it has it.
  return [...flag.slice(1)].findIndex(letter => !short.includes(letter)) === flag.length - 2
}

/**
 * The place of the image in `pull <image>` / `run ... <image> ...`: the first word that is no flag and no flag's value; -1
 * without one. An expression there is the image, checked where it is set, or a flag: after it only a tagged name counts.
 */
function commandImage(words: readonly Word[]): number {
  const verb = words[0] === 'docker' ? 1 : 0
  const name = words[verb]
  const switches = typeof name === 'string' ? SWITCHES.get(name) : undefined
  if (switches === undefined) return -1
  let known = true
  for (let i = verb + 1; i < words.length; i++) {
    const word = words[i]!
    if (typeof word !== 'string') known &&= word.kind === 'spread'
    else if (word.startsWith('-') && word !== '--') i += takesNext(word, switches) ? 1 : 0
    else if (word !== '--') return IMAGE_SHAPE.test(word) && (known || /[:@]/.test(word)) ? i : -1
  }
  return -1
}

type Report = (line: number, ref: string) => void
/** An image named in a file, by line. */
type ImageRef = readonly [line: number, ref: string]

function checkText(text: string, firstLine: number, report: Report): void {
  text.split('\n').forEach((line, i) => {
    const from = FROM_LINE.exec(line)?.[1]
    // `COPY --from=build` and `FROM scratch` name no image.
    if (
      from !== undefined &&
      from !== 'scratch' &&
      (!line.includes('--from=') || /[:@/]/.test(from))
    )
      report(firstLine + i, from)
  })
}

/** An exported string constant: its name, its text and where the literal stands in its own file. */
type ExportedString = readonly [name: string, text: string, pos: number, end: number]

/** The exported string constants of one CLI file: a template in another file may use one. */
function exportedStrings(sf: ts.SourceFile): ExportedString[] {
  const out: ExportedString[] = []
  for (const st of sf.statements) {
    if (
      !ts.isVariableStatement(st) ||
      !st.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
    )
      continue
    for (const d of st.declarationList.declarations)
      if (ts.isIdentifier(d.name) && d.initializer && ts.isStringLiteralLike(d.initializer))
        out.push([d.name.text, d.initializer.text, d.initializer.pos, d.initializer.end])
  }
  return out
}

/** The literal of an exported string, as the scan of another file reads it: its text at its place. */
const literalOf = ([name, text, pos, end]: ExportedString): [string, ts.Expression] => [
  name,
  ts.setTextRange(ts.factory.createStringLiteral(text), { pos, end }),
]

function checkSource(
  sf: ts.SourceFile,
  shared: ReadonlyMap<string, ts.Expression>,
  report: Report,
): void {
  const consts = new Map(shared)
  const collect = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer)
      consts.set(node.name.text, node.initializer)
    ts.forEachChild(node, collect)
  }
  collect(sf)
  const lineOf = (node: ts.Node): number =>
    sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
  /** A literal's text, a template's with string constants filled in and `${...}` for anything else. */
  const textOf = (node: ts.Node): string | null => {
    if (ts.isStringLiteralLike(node)) return node.text
    if (!ts.isTemplateExpression(node)) return null
    const span = (s: ts.TemplateSpan): string => {
      const set = ts.isIdentifier(s.expression) ? consts.get(s.expression.text) : undefined
      return (set !== undefined && ts.isStringLiteralLike(set) ? set.text : '${}') + s.literal.text
    }
    return node.head.text + node.templateSpans.map(span).join('')
  }
  /** Every image an expression in an image position can be. */
  const checkImage = (wrapped: ts.Expression, seen: ReadonlySet<ts.Node> = new Set()): void => {
    const node = unwrapExpression(wrapped)
    if (seen.has(node)) return
    const next = new Set(seen).add(node)
    const text = textOf(node)
    if (text !== null) report(lineOf(node), text)
    else if (ts.isConditionalExpression(node))
      for (const branch of [node.whenTrue, node.whenFalse]) checkImage(branch, next)
    else if (ts.isBinaryExpression(node))
      for (const side of [node.left, node.right]) checkImage(side, next)
    else if (ts.isIdentifier(node)) {
      const set = consts.get(node.text)
      if (set !== undefined) checkImage(set, next)
    } else if (ts.isCallExpression(node)) for (const arg of node.arguments) checkImage(arg, next)
    else if (ts.isArrayLiteralExpression(node)) for (const el of node.elements) checkImage(el, next)
    else if (ts.isObjectLiteralExpression(node))
      for (const p of node.properties)
        if (ts.isPropertyAssignment(p)) checkImage(p.initializer, next)
  }
  const visit = (node: ts.Node): void => {
    if ((ts.isVariableDeclaration(node) || ts.isPropertyAssignment(node)) && node.initializer) {
      const name =
        ts.isIdentifier(node.name) || ts.isStringLiteralLike(node.name) ? node.name.text : ''
      // An `image` object (a VM disk image, a compose model) is no reference.
      if (IMAGE_NAME.test(name) && !(name === 'image' && !isReference(node.initializer)))
        checkImage(node.initializer)
    }
    const text = textOf(node)
    if (text !== null) checkText(text, lineOf(node), report)
    if (ts.isArrayLiteralExpression(node)) {
      const words = node.elements.map(
        (el): Word => textOf(el) ?? { kind: ts.isSpreadElement(el) ? 'spread' : 'unknown' },
      )
      const image = node.elements[commandImage(words)]
      if (image !== undefined) report(lineOf(image), textOf(image)!)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

/** Whether an `image` value can be a reference: not an object, an array or a call's result. */
const isReference = (node: ts.Expression): boolean =>
  !ts.isObjectLiteralExpression(node) &&
  !ts.isArrayLiteralExpression(node) &&
  !ts.isCallExpression(node)

function check(ctx: RepoInvariantContext): readonly string[] {
  const out = new Set<string>()
  const files = ROOTS.flatMap(root => (ctx.exists(root) ? ctx.files(root) : []))
  const shared = new Map(
    files
      .filter(f => SOURCE.test(f))
      .flatMap(f =>
        ctx.scan(import.meta.url, 'exported-strings', f, (_rel, _text, sf) =>
          exportedStrings(sf()),
        ),
      )
      .map(s => [s[0], s]),
  )
  const sharedNames = new Set(shared.keys())
  for (const file of files) {
    const report: Report = (line, ref) => {
      if (!isPinned(ref))
        out.add(
          `${file}:${line}: the image ${ref} has no digest; name it as <image>:<tag>@sha256:<digest>`,
        )
    }
    if (SOURCE.test(file)) {
      // The strings of other files that this one can name are part of the scan's id.
      const used = referencedNames(ctx.read(file), sharedNames).map(name => shared.get(name)!)
      const refs = ctx.scan(
        import.meta.url,
        `images:${JSON.stringify(used)}`,
        file,
        (_rel, _text, sf) => {
          const found: ImageRef[] = []
          checkSource(sf(), new Map(used.map(literalOf)), (line, ref) => found.push([line, ref]))
          return found
        },
      )
      for (const [line, ref] of refs) report(line, ref)
    } else if (/\.ya?ml$/.test(file))
      ctx
        .read(file)
        .split('\n')
        .forEach((line, i) => {
          const ref = YAML_IMAGE.exec(line)?.[1]
          if (ref !== undefined) report(i + 1, ref)
        })
    else if (/(?:^|\/)Dockerfile[^/]*$/.test(file)) checkText(ctx.read(file), 1, report)
    else if (/\.(?:sh|ps1)$/.test(file))
      ctx
        .read(file)
        .split('\n')
        .forEach((line, i) => {
          const words = line.trim().split(/\s+/)
          const at = words.indexOf('docker')
          const command = at === -1 || line.trim().startsWith('#') ? [] : words.slice(at)
          const ref = command[commandImage(command)]
          if (ref !== undefined) report(i + 1, ref)
        })
  }
  return [...out]
}

const DIGEST = `sha256:${'0'.repeat(64)}`
export const invariant: RepoInvariant = {
  id: 'cli-images-pinned',
  description: 'every image the CLI builds on, runs or pulls has a digest',
  check,
  fixtures: {
    clean: {
      'packages/cli/src/a.mjs': `export const GATE_IMAGE = 'node:22@${DIGEST}'\nexport const file = \`FROM \${GATE_IMAGE}\`\n`,
      'packages/cli/assets/docker-compose.yml': `services:\n  a:\n    image: proxy:1@${DIGEST}\n  b:\n    image: ghcr.io/kovo-sh/kovo:\${V:-latest}\n`,
    },
    violating: {
      'packages/cli/src/a.mjs': `export const file = ['# made by Kovo', 'FROM node:22-bookworm-slim'].join('\\n')\n`,
    },
  },
}
