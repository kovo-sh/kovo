#!/usr/bin/env node
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { parseArgs } from 'node:util'

const FLASH = /(?<![\w/-])flash(?:_lite)?(?![\w/-])/gi
const ROLE =
  /(?:^|[^a-z0-9])(?:orchestrator|council|coordinator|audit|workflow|invoke_subagent)(?![a-z0-9])/i
const MODEL_KEY =
  /(?:^|[^a-z0-9])model["']?(?:\s*[:=,]\s*|\s+(?:(?:should be|must be|is|to)\s+)?)["']?$/i
const ROLE_VALUE =
  /\b(?:orchestrator|council|coordinator|audit|workflow)["']?(?:\s*[:=]\s*|\s+(?:(?:is|to|uses?)\s+)?)["']?$/i
const RECOMMEND =
  /\b(?:use|choose|prefer|select|pick|pass|recommend|(?:runs?|defaults?) (?:on|to))\s+["']?$/i
const AS_ROLE =
  /^["']?\s+as\s+(?:(?:the|an?)\s+)?(?:(?:workflow|audit|council)\s+)?(?:orchestrator|council|coordinator)\b/i
const PROHIBITION =
  /\b(?:never|do not|don't|must not|forbids?|forbidden|disallow(?:s|ed)?|bans?|banned)\b/i
const FORBIDDEN_VALUE = /^["']?\s+(?:is\s+)?(?:forbidden|banned|disallowed|not allowed)\b/i
const CLAUSE_BREAK = /;|(?<=[.!?])\s+|,?\s+\b(?:but|however)\s+|,\s+(?=(?:use|choose|pass|set)\b)/i
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__)(?:\/|$)|\.(?:test|spec)\.[^.]+$/

function scanPaths(root: string, dir: string, extension: RegExp): string[] {
  return readdirSync(join(root, dir), { withFileTypes: true }).flatMap(entry => {
    const path = `${dir}/${entry.name}`
    if (TEST_PATH.test(path) || path === 'scripts/check-no-flash-orchestrator.mts') return []
    if (entry.isDirectory()) return scanPaths(root, path, extension)
    return entry.isFile() && extension.test(entry.name) ? [path] : []
  })
}

function plainText(line: string): string {
  return line
    .replace(/`|\*\*|__/g, '')
    .replace(/\\(["'])/g, '$1')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
}

function specifiesFlash(
  line: string,
  preceding: string,
  roleInBlock: boolean,
  roleInHeading: boolean,
): boolean {
  return line.split(CLAUSE_BREAK).some((clause, i) => {
    for (const model of clause.matchAll(FLASH)) {
      const before =
        (i === 0 && /^[\s"']*$/.test(clause.slice(0, model.index)) ? preceding + ' ' : '') +
        clause.slice(0, model.index)
      const after = clause.slice(model.index + model[0].length)
      if (PROHIBITION.test(before) || FORBIDDEN_VALUE.test(after)) continue
      if (ROLE_VALUE.test(before) || AS_ROLE.test(after)) return true
      if (roleInBlock && MODEL_KEY.test(before)) return true
      if ((roleInHeading || ROLE.test(clause)) && RECOMMEND.test(before)) return true
    }
    return false
  })
}

function violations(source: string, markdown: boolean): number[] {
  const lines = source.split(/\r?\n/)
  const found: number[] = []
  const headings: Array<{ level: number; role: boolean }> = []
  let block: Array<{ line: number; value: string }> = []
  let inFence = false

  // A model field can borrow its role from the surrounding template or Markdown section.
  function flush(): void {
    const roleInHeading = headings.some(h => h.role)
    const roleInBlock = roleInHeading || block.some(row => ROLE.test(row.value))
    for (const [i, row] of block.entries()) {
      if (specifiesFlash(row.value, block[i - 1]?.value ?? '', roleInBlock, roleInHeading))
        found.push(row.line)
    }
    block = []
  }

  for (const [i, raw] of lines.entries()) {
    if (markdown && /^\s*(?:```|~~~)/.test(raw)) {
      flush()
      inFence = !inFence
      continue
    }
    const heading = markdown && !inFence ? /^\s*(#{1,6})\s+/.exec(raw) : null
    if (heading) {
      flush()
      const level = heading[1]!.length
      while ((headings.at(-1)?.level ?? 0) >= level) headings.pop()
      headings.push({ level, role: ROLE.test(plainText(raw)) })
    } else if (!raw.trim()) {
      flush()
      continue
    }
    block.push({ line: i + 1, value: plainText(raw) })
  }
  flush()
  return found
}

export function main(argv: string[] = process.argv.slice(2)): number {
  const { values } = parseArgs({ args: argv, options: { root: { type: 'string' } } })
  const root = values.root ?? process.cwd()
  const paths = [
    ...scanPaths(root, '.agents', /\.md$/),
    ...scanPaths(root, 'scripts', /\.(?:ts|mts|mjs|js)$/),
  ].sort()
  let failed = false
  for (const path of paths) {
    const source = readFileSync(join(root, path), 'utf8')
    if (!/\bflash(?:_lite)?\b/i.test(source)) continue
    for (const line of violations(source, path.endsWith('.md'))) {
      console.error(
        `${path}:${line}: Flash orchestration model is forbidden. Use inherit or Gemini Neon High.`,
      )
      failed = true
    }
  }
  return failed ? 1 : 0
}

if (import.meta.main) process.exitCode = main()
