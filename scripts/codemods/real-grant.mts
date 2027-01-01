/**
 * real-grant — puts the real grant (`tests/helpers/real-grant.ts`) where a test forces a hand-made copy into `Grant`.
 *
 *   node scripts/codemods/real-grant.mts [--dry-run | --write] <files...>
 *
 * For every `{ ..members } as unknown as Grant` that `scanInternalMockHits` finds:
 *
 *   1. Swap. The setup of the run (origins, accounts, tier, environment) is read from the members. What they leave open
 *      (`canRead: () => true` names no origin) is tried with each value in scope.
 *   2. Shrink. The members are overrides over the real grant. All go at once; when the file then fails, one at a time, to
 *      name those that have to stay and the assertion that needs each.
 *   3. Judge. Converted only with no override left: the file type-checks, each case that passed still passes, and the real
 *      grant gave every answer that the copy gave. Anything else leaves the file as it was, with the reason.
 *
 * The test context is passed down to the cast: as a parameter of the test, and of the helpers of the file on the way. A copy
 * that the whole file shares becomes a function of it. A helper that other files call is skipped: they pass no context.
 *
 * A trial never touches the working tree: the processes of its tests read the changed text through `real-grant-preload.mts`.
 * `--write` therefore only writes a file that is proven. No trial can start a browser. A cast that no test reaches
 * without one is skipped, for nothing would show what the swap broke.
 *
 * It does not show that a test still notices each fault it noticed before: with the scope policy of a real run, some code no
 * longer asks the grant what it asked the copy. Plant faults where the product reads the grant before an old test goes.
 * Exit: 0 every cast is judged, 2 usage.
 */
import { spawn } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { type Member, membersOf, setupsOf } from './real-grant-read.mts'
import {
  applied,
  contextAt,
  type Found,
  grantCasts,
  nodesOf,
  parse,
  swapped,
} from './real-grant-swap.mts'
import { type Difference, typeChecked, TypeCheck, Tests } from './real-grant-trials.mts'

const TAG = 'real-grant'

type Judgement =
  | { readonly kind: 'converted'; readonly setup: string }
  | { readonly kind: 'another cast of the file stays'; readonly setup: string }
  | { readonly kind: 'not written in the cast' }
  | { readonly kind: 'no test without a browser reaches it'; readonly tests: readonly string[] }
  | { readonly kind: 'no origin to read'; readonly detail: string }
  | { readonly kind: 'no test context'; readonly detail: string }
  | { readonly kind: 'another answer'; readonly differences: readonly Difference[] }
  | { readonly kind: 'does not type-check'; readonly detail: string }
  | ({ readonly kind: 'needs an override'; readonly overrides: readonly Kept[] } & Differing)
  | ({ readonly kind: 'fails with every override'; readonly detail: string } & Differing)

interface Differing {
  /** Where the real grant answered the failing tests otherwise than the copy. */
  readonly differences: readonly Difference[]
}

/** An override that has to stay, and what fails without it. */
interface Kept {
  readonly member: string
  readonly failure: string
}

interface CastReport {
  readonly line: number
  readonly judgement: Judgement
}

interface FileReport {
  readonly file: string
  readonly casts: readonly CastReport[]
  /** The changed file; `null` when a cast of it stays. */
  readonly text: string | null
}

// --- One cast -----------------------------------------------------------------------------------------------------------

const objectOf = (parts: readonly string[]): string => `({ ${parts.join(', ')} })`

interface Judged {
  readonly judgement: Judgement
  readonly text: string | null
}

async function judge(
  types: TypeCheck,
  tests: Tests,
  file: string,
  text: string,
  found: Found | null,
): Promise<Judged> {
  const left = (judgement: Judgement): Judged => ({ judgement, text: null })
  if (found === null) return left({ kind: 'not written in the cast' })
  const sf = found.cast.getSourceFile()
  const start = found.cast.getStart(sf)
  const unreached = "(() => { throw new Error('a test reached the grant') })()"
  const thrown = applied(text, [{ start, end: found.cast.end, text: unreached }])
  if ((await tests.failureOf(thrown)).failure === null)
    return left({ kind: 'no test without a browser reaches it', tests: tests.files })
  const context = contextAt(found.cast, sf, new Set())
  if (context.kind === 'none') return left({ kind: 'no test context', detail: context.why })
  const members = membersOf(found.object, sf)
  // The checker knows only the nodes of its own program.
  const setups = types.with(file, text, (known, program) => {
    const same = [...nodesOf(known)].find(
      n => n.getStart(known) === start && n.end === found.cast.end,
    )
    const own = same && ts.isExpression(same) ? same : found.cast
    const object = [...nodesOf(own)].find(ts.isObjectLiteralExpression)
    const read = object ? membersOf(object, known) : members
    return setupsOf(own, read, program.getTypeChecker())
  })
  if (typeof setups === 'string') return left({ kind: 'no origin to read', detail: setups })

  const compared = (setup: string) =>
    swapped(sf, file, found, context, setup, real => {
      const copy = objectOf(members.map(m => m.text))
      return `globalThis.compareGrants(${real}, ${copy})`
    })
  const reasons: Judgement[] = []
  const failing: { setup: string; failure: string }[] = []
  for (const setup of setups) {
    const bare = swapped(sf, file, found, context, setup, real => real)
    const typed = typeChecked(types, file, text, bare)
    if (typed.kind === 'error') {
      reasons.push({ kind: 'does not type-check', detail: `${typed.detail} with ${setup}` })
      continue
    }
    const { failure } = await tests.failureOf(typed.text)
    if (failure !== null) {
      failing.push({ setup, failure })
      continue
    }
    const { differences } = await tests.failureOf(compared(setup))
    if (differences.length === 0)
      return { judgement: { kind: 'converted', setup }, text: typed.text }
    reasons.unshift({ kind: 'another answer', differences })
  }
  const differing = reasons.find(r => r.kind === 'another answer')
  if (differing) return left(differing)

  let broken: (Differing & { readonly detail: string }) | null = null
  for (const { setup } of failing) {
    const { differences } = await tests.failureOf(compared(setup))
    const withThe = (kept: readonly Member[]) =>
      swapped(sf, file, found, context, setup, real =>
        objectOf([`...${real}`, ...kept.map(m => m.text)]),
      )
    let kept: readonly Member[] = members
    const all = await tests.failureOf(withThe(kept))
    if (all.failure !== null) {
      broken ??= { detail: all.failure, differences }
      continue
    }
    const needed = new Map<Member, string>()
    for (let went = true; went;) {
      went = false
      for (const member of kept) {
        const less = kept.filter(m => m !== member)
        const { failure } = await tests.failureOf(withThe(less))
        if (failure !== null) needed.set(member, failure)
        else {
          kept = less
          went = true
        }
      }
    }
    const overrides = kept.map(m => ({ member: m.text, failure: needed.get(m) ?? '' }))
    return left({ kind: 'needs an override', overrides, differences })
  }
  if (broken) return left({ kind: 'fails with every override', ...broken })
  return left(reasons[0] ?? { kind: 'no origin to read', detail: 'no setup' })
}

/** The text as oxfmt writes it, when the file was formatted so before. */
function formatted(root: string, file: string, before: string, text: string): Promise<string> {
  const bin = fileURLToPath(new URL('../../node_modules/.bin/oxfmt', import.meta.url))
  const config = fileURLToPath(new URL('../../.oxfmtrc.json', import.meta.url))
  const format = async (source: string): Promise<string> => {
    const child = spawn(bin, ['-c', config, `--stdin-filepath=${file}`], {
      cwd: root,
      stdio: ['pipe', 'pipe', 'inherit'],
    })
    let out = ''
    child.stdout.on('data', chunk => (out += String(chunk)))
    const ended = Promise.withResolvers<number | null>()
    child.on('error', ended.reject)
    child.on('close', ended.resolve)
    child.stdin.end(source)
    if ((await ended.promise) !== 0) throw new Error(`oxfmt cannot read the new ${file}`)
    return out
  }
  return format(before).then(own => (own === before ? format(text) : text))
}

const stays = ({ line, judgement }: CastReport): CastReport =>
  judgement.kind === 'converted'
    ? { line, judgement: { kind: 'another cast of the file stays', setup: judgement.setup } }
    : { line, judgement }

async function convertFile(root: string, types: TypeCheck, file: string): Promise<FileReport> {
  const before = readFileSync(join(root, file), 'utf8')
  const count = grantCasts(parse(file, before), file).length
  if (count === 0) return { file, casts: [], text: null }
  const tests = await Tests.of(root, file)
  const casts: CastReport[] = []
  let text = before
  // From the last to the first: what is converted below moves no cast above it out of the list.
  for (let index = count - 1; index >= 0; index -= 1) {
    const sf = parse(file, text)
    const one = grantCasts(sf, file)[index]
    if (!one) throw new Error(`${file}: a cast went away with another`)
    const judged = await judge(types, tests, file, text, one.found)
    const line = grantCasts(parse(file, before), file)[index]?.line ?? one.line
    casts.unshift({ line, judgement: judged.judgement })
    text = judged.text ?? text
  }
  // A file is converted whole or not at all.
  if (casts.some(({ judgement }) => judgement.kind !== 'converted'))
    return { file, casts: casts.map(stays), text: null }
  return { file, casts, text: await formatted(root, file, before, text) }
}

// --- The command --------------------------------------------------------------------------------------------------------

const listed = (differences: readonly Difference[]): string =>
  differences.map(d => `\n    ${d.question}: copy ${d.copy}, real ${d.real}`).join('')

function describe(j: Judgement): string {
  switch (j.kind) {
    case 'converted':
    case 'another cast of the file stays':
      return j.setup
    case 'not written in the cast':
      return 'the object is made elsewhere in the file'
    case 'no test without a browser reaches it':
      return j.tests.join(', ') || 'no test loads the file'
    case 'no origin to read':
    case 'no test context':
    case 'does not type-check':
      return j.detail
    case 'fails with every override':
      return j.detail + listed(j.differences)
    case 'another answer':
      return listed(j.differences)
    case 'needs an override': {
      const kept = j.overrides.map(o => `\n    ${o.member}\n      without it: ${o.failure}`)
      return kept.join('') + listed(j.differences)
    }
  }
}

const USAGE = `usage: node scripts/codemods/${TAG}.mts [--dry-run | --write] [--root <dir>] <files...>`

async function main(argv: readonly string[]): Promise<number> {
  const options = {
    'dry-run': { type: 'boolean' },
    write: { type: 'boolean' },
    root: { type: 'string' },
  } as const
  let args
  try {
    args = parseArgs({ args: [...argv], options, allowPositionals: true })
  } catch (err) {
    console.error(`${TAG}: ${String(err)}\n${USAGE}`)
    return 2
  }
  const { values, positionals } = args
  const root = resolve(values.root ?? process.cwd())
  const files = [...new Set(positionals.map(f => relative(root, resolve(root, f))))]
  const missing = positionals.filter(f => f === '' || !existsSync(resolve(root, f)))
  if (files.length === 0 || missing.length > 0 || (values.write && values['dry-run'])) {
    console.error(`${TAG}: no such file: ${missing.join(', ') || '(none given)'}\n${USAGE}`)
    return 2
  }
  const started = performance.now()
  const types = new TypeCheck(root, files)
  const counts = new Map<string, number>()
  const waiting = [...files]
  const work = async (): Promise<void> => {
    for (let file = waiting.shift(); file !== undefined; file = waiting.shift()) {
      const report = await convertFile(root, types, file)
      for (const { line, judgement } of report.casts) {
        const { kind } = judgement
        counts.set(kind, (counts.get(kind) ?? 0) + 1)
        const verdict = kind === 'converted' ? kind : `skipped, ${kind}`
        console.log(`${file}:${line} ${verdict}: ${describe(judgement)}`)
      }
      if (report.casts.length === 0) console.log(`${file} has no cast to Grant`)
      if (values.write && report.text !== null) writeFileSync(join(root, file), report.text)
    }
  }
  await Promise.all(Array.from({ length: availableParallelism() }, work))
  const total = [...counts.values()].reduce((sum, n) => sum + n, 0)
  const seconds = Math.round((performance.now() - started) / 1000)
  const mode = values.write ? 'written' : 'dry run, nothing written'
  console.log(`\n${total} casts in ${files.length} files, ${seconds} s (${mode})`)
  for (const [kind, n] of [...counts].sort((x, y) => y[1] - x[1])) console.log(`  ${n} ${kind}`)
  return 0
}

process.exitCode = await main(process.argv.slice(2))
