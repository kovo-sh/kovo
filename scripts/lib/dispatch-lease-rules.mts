import { readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'

const { leaseGlobsOverlap }: { leaseGlobsOverlap: (left: string, right: string) => boolean } =
  createRequire(import.meta.url)('./kovo-dispatch-greening.mjs')

const RULE_DIR = '.agents/rules'
const FRONTMATTER = /^\uFEFF?---[ \t]*\r?\n((?:[\s\S]*?\r?\n)?)---[ \t]*(?:\r?\n|$)/
const FLOW_ITEM =
  /(?:^|,)\s*("(?:\\.|[^"\\])*"|'(?:''|[^'])*'|(?:\{[^{}]*\}|[^,{}])*?)(?=\s*(?:,|$))/g

type RuleFile = { relPath: string; content: string }
type SelectionOptions = {
  lease?: string[]
  allowKernel?: boolean
  kernelReview?: boolean
  mode?: string
}

function unquote(value: string): string {
  if (value.startsWith('"') && value.endsWith('"'))
    return value.slice(1, -1).replace(/\\(["\\])/g, '$1')
  if (value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1).replace(/''/g, "'")
  return value
}

/** Read the glob list from simple YAML frontmatter. Trigger and description are metadata. */
function ruleGlobs(frontmatter: string): string[] {
  const flow = /^globs:[ \t]*\[([\s\S]*?)\][ \t]*(?:#.*)?$/m.exec(frontmatter)
  if (flow)
    return [...flow[1].matchAll(FLOW_ITEM)].map(([, value]) => unquote(value)).filter(Boolean)

  const block = /^globs:[ \t]*(?:#[^\r\n]*)?\r?\n((?:[ \t]*-[ \t]+[^\r\n]+\r?\n)*)/m.exec(
    frontmatter,
  )
  return [...(block?.[1] ?? '').matchAll(/^[ \t]*-[ \t]+(.+)$/gm)]
    .map(([, value]) => unquote(value.replace(/\s+#.*$/, '').trim()))
    .filter(Boolean)
}

export function selectMatchingRuleFiles(
  repoRoot: string,
  { lease = [], allowKernel, kernelReview, mode = 'implement' }: SelectionOptions,
): RuleFile[] {
  const includeKernel = allowKernel || kernelReview
  if (mode !== 'implement' || (!lease.length && !includeKernel)) return []

  let filenames: string[]
  try {
    filenames = readdirSync(join(repoRoot, RULE_DIR), { withFileTypes: true })
      .filter(entry => entry.isFile() && entry.name.endsWith('.md'))
      .map(entry => entry.name)
      .sort()
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }

  const rules: RuleFile[] = []
  for (const filename of filenames) {
    const relPath = `${RULE_DIR}/${filename}`
    const content = readFileSync(join(repoRoot, relPath), 'utf8')
    const globs = ruleGlobs(FRONTMATTER.exec(content)?.[1] ?? '')
    const kernelRule = includeKernel && [filename, ...globs].some(value => /kernel/i.test(value))
    if (kernelRule || globs.some(glob => lease.some(path => leaseGlobsOverlap(glob, path)))) {
      rules.push({ relPath, content })
    }
  }
  return rules
}

export function formatInjectedRulesSection(rules: RuleFile[], maxBytes = Infinity): string {
  if (!rules.length) return ''

  const sections = rules.map(
    ({ relPath, content }) => `### ${relPath}\n\n${content.replace(FRONTMATTER, '').trim()}`,
  )
  const full = [`## Applicable Repo Rules (${RULE_DIR}/)`, ...sections].join('\n\n')
  if (Buffer.byteLength(full) <= maxBytes) return full

  const pointers = `Read ${rules.map(({ relPath }) => `\`${relPath}\``).join(', ')}`
  return Buffer.byteLength(pointers) <= maxBytes ? pointers : ''
}
