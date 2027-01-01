/**
 * uncast-browser-stand-ins: a test's stand-in for the outside browser loses its forced cast, so the compiler checks it.
 *
 *   const page = { url: () => '/' } as unknown as PlaywrightPage
 *   ->  const page: Pick<PlaywrightPage, 'url'> = { url: () => '/' }
 *   and every function that receives it: `read(page: PlaywrightPage)` -> `read(page: Pick<PlaywrightPage, 'url'>)`
 *
 * The casts are those `scanInternalMockHits` finds whose type names the browser (`BROWSER_TYPE`). For each one it removes
 * the cast and lets the type checker say where the value no longer fits. That place shrinks to the members the function
 * reads, also through the functions it hands the value on to (browser-slot-reads.mts). If the bare object does not
 * compile, or compiles only because nothing checks it, it is written again with `satisfies Pick<..>` or a declared type,
 * so that its own members are checked. A cast
 * is skipped, with the reason, when the function needs a member the stand-in lacks, when a member has the wrong type or
 * is itself an incomplete object, or when a type outside `--narrow` would have to change; a skipped cast leaves no edit behind.
 *
 * Only types change. For every edited file the JavaScript of the old and of the new text is compared, and an edited file
 * must type-check together with every file that imports it. With `--write` the project's own `tsc` checks the whole
 * project as well, for it rejects some code that the compiler API here accepts, and the changed test files run without a
 * real browser. A file that fails one of these gets its old text back.
 *
 *   node scripts/codemods/uncast-browser-stand-ins.mts [--dry-run | --write] [--root <repo>]
 *     [--narrow <path prefix> ...] <test file> [<test file> ...]
 *
 * `--narrow`: where a parameter type may shrink besides the named files (default `src/`, never a confirmation-kernel file).
 * Exit: 0 done, 1 an edited file was undone, 2 usage or setup error.
 */
import { existsSync, globSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { isTransparentExpressionWrapper } from '../lib/ts-unwrap-expression.mts'
import {
  type InternalMockHit,
  scanInternalMockHits,
} from '../static-invariants/no-internal-mocks.mts'
import {
  BROWSER_TYPE,
  browserRefIn,
  isSlotDeclaration,
  parameterFor,
  placeOf,
  propertyOf,
  type Slot,
  SlotReads,
} from './browser-slot-reads.mts'
import {
  applyEdits,
  type Edit,
  failingTests,
  formatLike,
  javascriptOf,
  projectErrors,
  withoutUnusedTypes,
} from './types-only-checks.mts'

const TAG = 'uncast-browser-stand-ins'

type SkipKind =
  | 'missing member'
  | 'wrong member type'
  | 'incomplete member'
  | 'unread member'
  | 'whole type needed'
  | 'outside --narrow'
  | 'held by another cast'
  | 'not followed'

type Outcome =
  | { readonly kind: 'converted'; readonly edits: ReadonlyMap<string, Edit> }
  | { readonly kind: 'skipped'; readonly reason: SkipKind; readonly detail: string }
  | { readonly kind: 'undone'; readonly detail: string }

interface CastSite {
  readonly line: number
  readonly type: string
  readonly start: number
  /** The forced object: its code and the line it starts on in the unedited text. */
  readonly fake: string
  outcome: Outcome | null
}

type Skip = Extract<Outcome, { kind: 'skipped' }>
const skip = (reason: SkipKind, detail: string): Skip => ({ kind: 'skipped', reason, detail })

/**
 * `bare`: only the cast is gone. `probe`: the bare object compiles; does it also compile as `unknown`? Then nobody checks
 * it. `typed`: the object itself says which members of the type it has.
 */
type Mode = 'bare' | 'probe' | 'typed'

interface Attempt {
  readonly site: CastSite
  readonly mode: Mode
  readonly edits: Map<string, Edit>
  readonly bareSkip: Skip | null
  /** What a probe stands for: the edits of the bare object that compiled. */
  readonly bare: ReadonlyMap<string, Edit>
  /** The cast, or the variable it is the value of, in the unedited text. */
  readonly own: readonly [start: number, end: number]
}

interface FileState {
  readonly file: string
  readonly sites: CastSite[]
  attempt: Attempt | null
}

const keyOf = (e: Edit): string => `${e.file}:${e.start}`

/** The offset in the unedited text of an offset in the edited one, or null inside replaced text. */
function originalOffset(edits: readonly Edit[], at: number): number | null {
  let shift = 0
  for (const e of edits.toSorted((a, b) => a.start - b.start)) {
    const start = e.start + shift
    if (at < start) break
    if (at < start + e.text.length) return null
    shift += e.text.length - (e.end - e.start)
  }
  return at - shift
}

const isCast = (n: ts.Node): n is ts.AsExpression => ts.isAsExpression(n)

function findNode<T extends ts.Node>(
  sf: ts.SourceFile,
  test: (n: ts.Node) => n is T,
  where: (n: T) => boolean,
): T | null {
  const visit = (n: ts.Node): T | undefined => (test(n) && where(n) ? n : n.forEachChild(visit))
  return visit(sf) ?? null
}

/** The outermost node that covers exactly a diagnostic's span, else the deepest around its start. */
function nodeAt(sf: ts.SourceFile, start: number, length: number): ts.Node {
  let node: ts.Node = sf
  for (;;) {
    const inner: ts.Node | undefined = node.forEachChild(c =>
      c.getStart(sf) <= start && start < c.end ? c : undefined,
    )
    if (inner === undefined) return node
    node = inner
    if (ts.isShorthandPropertyAssignment(node)) return node.name
    if (node.getStart(sf) === start && node.end === start + length) return node
  }
}

const messageOf = (d: ts.Diagnostic): string => ts.flattenDiagnosticMessageText(d.messageText, '\n')
const diagnosticKey = (d: ts.Diagnostic): string => `${d.code} ${messageOf(d)}`

const quoted = (names: Iterable<string>): string => [...names].map(n => `'${n}'`).join(' | ')

/** TS7006, TS7031, TS7019, TS7053: the bare object lost the types its functions got from the cast. */
const IMPLICIT_ANY: ReadonlySet<number> = new Set([7006, 7019, 7031, 7053])

class Uncast {
  readonly #root: string
  readonly #narrow: readonly string[]
  readonly #options: ts.CompilerOptions
  readonly #original = new Map<string, string>()
  readonly #states: FileState[]
  readonly #kernel: ReadonlySet<string>
  readonly #roots: readonly string[]
  readonly #parsed = new Map<string, ts.SourceFile>()
  readonly #importers = new Map<string, string[]>()
  readonly #baseDiagnostics = new Map<string, ReadonlyMap<string, number>>()
  readonly #base: ts.Program
  readonly #reads: SlotReads
  #program: ts.Program

  constructor(root: string, files: readonly string[], narrow: readonly string[]) {
    this.#root = root
    this.#narrow = narrow
    const config = ts.getParsedCommandLineOfConfigFile(
      join(root, 'tsconfig.json'),
      {},
      {
        ...ts.sys,
        onUnRecoverableConfigFileDiagnostic: d => {
          throw new Error(messageOf(d))
        },
      },
    )
    if (config === undefined) throw new Error('tsconfig.json: unreadable')
    this.#options = { ...config.options, noEmit: true, incremental: false }
    this.#kernel = kernelFiles(root)
    const helpers = files.filter(f => !isTestFile(f)).map(f => basename(f))
    const callers = globSync('tests/**/*.{ts,mts}', { cwd: root }).filter(f => {
      const text = helpers.length === 0 ? '' : readFileSync(join(root, f), 'utf8')
      return helpers.some(h => text.includes(h))
    })
    const product = config.fileNames.map(f => relative(root, f)).filter(f => f.startsWith('src/'))
    this.#roots = [...new Set([...product, ...files, ...callers])].map(f => join(root, f))
    this.#states = files.map(file => ({ file, sites: [], attempt: null }))
    this.#base = this.#program = this.#compile([])
    const ours = this.#base
      .getSourceFiles()
      .filter(sf => sf.fileName.startsWith(`${root}/`) && !sf.fileName.includes('/node_modules/'))
    for (const sf of ours)
      for (const s of sf.statements)
        if (
          (ts.isImportDeclaration(s) || ts.isExportDeclaration(s)) &&
          s.moduleSpecifier !== undefined &&
          ts.isStringLiteral(s.moduleSpecifier) &&
          s.moduleSpecifier.text.startsWith('.')
        ) {
          const target = this.#rel(resolve(dirname(sf.fileName), s.moduleSpecifier.text))
          this.#importers.set(target, [
            ...(this.#importers.get(target) ?? []),
            this.#rel(sf.fileName),
          ])
        }
    this.#reads = new SlotReads(this.#base, ours, root)
  }

  #rel(path: string): string {
    return relative(this.#root, path)
  }

  text(file: string): string {
    const known = this.#original.get(file)
    if (known !== undefined) return known
    const text = readFileSync(join(this.#root, file), 'utf8')
    this.#original.set(file, text)
    return text
  }

  #compile(edits: readonly Edit[], texts?: ReadonlyMap<string, string>): ts.Program {
    const overlay =
      texts ??
      new Map(
        [...Map.groupBy(edits, e => e.file)].map(([f, es]) => [f, applyEdits(this.text(f), es)]),
      )
    const host = ts.createCompilerHost(this.#options, true)
    const read = host.getSourceFile.bind(host)
    host.getSourceFile = (fileName, languageVersion) => {
      const text = overlay.get(this.#rel(fileName))
      if (text !== undefined) {
        const last = this.#program?.getSourceFile(fileName)
        return last?.text === text
          ? last
          : ts.createSourceFile(fileName, text, languageVersion, true)
      }
      const known = this.#parsed.get(fileName)
      if (known !== undefined) return known
      const sf = read(fileName, languageVersion)
      if (sf !== undefined) this.#parsed.set(fileName, sf)
      return sf
    }
    this.#program = ts.createProgram(this.#roots, this.#options, host, this.#program)
    return this.#program
  }

  #source(program: ts.Program, file: string): ts.SourceFile {
    const sf = program.getSourceFile(join(this.#root, file))
    if (sf === undefined) throw new Error(`${file} is not part of the program`)
    return sf
  }

  /** The diagnostics of a file that it did not have before any edit. */
  #newDiagnostics(file: string): ts.Diagnostic[] {
    const all = (p: ts.Program) => {
      const sf = this.#source(p, file)
      return [...p.getSyntacticDiagnostics(sf), ...p.getSemanticDiagnostics(sf)]
    }
    let before = this.#baseDiagnostics.get(file)
    if (before === undefined) {
      before = new Map(
        [...Map.groupBy(all(this.#base), diagnosticKey)].map(([k, v]) => [k, v.length]),
      )
      this.#baseDiagnostics.set(file, before)
    }
    const left = new Map(before)
    return all(this.#program).filter(d => {
      const n = left.get(diagnosticKey(d)) ?? 0
      left.set(diagnosticKey(d), n - 1)
      return n <= 0
    })
  }

  /** Every edit that stands: of converted casts, and of the ones being tried. */
  edits(): Edit[] {
    const all = new Map<string, Edit>()
    for (const s of this.#states) {
      for (const { outcome } of s.sites)
        if (outcome?.kind === 'converted') for (const [k, e] of outcome.edits) all.set(k, e)
      for (const [k, e] of s.attempt?.edits ?? []) all.set(k, e)
    }
    return [...all.values()]
  }

  #editsOf(file: string): Edit[] {
    return this.edits().filter(e => e.file === file)
  }

  convert(): readonly FileState[] {
    for (const s of this.#states) this.#nextCast(s)
    for (let pass = 1; this.#states.some(s => s.attempt !== null); pass++) {
      this.#compile(this.edits())
      const tried = this.#states.filter(s => s.attempt !== null)
      console.error(`${TAG}: pass ${pass}, ${tried.length} file(s) in work`)
      const steps = tried.map(s => ({ s, step: this.#judge(s) }))
      for (const { s, step } of steps) this.#advance(s, step)
    }
    for (const s of this.#states) this.#dropHeld(s)
    return this.#states
  }

  /** An object without its cast is not checked while another cast still forces what holds it: that is no conversion. */
  #dropHeld(s: FileState): void {
    const edits = this.#editsOf(s.file)
    const text = applyEdits(this.text(s.file), edits)
    for (const hit of scanInternalMockHits(text, s.file)) {
      if (hit.kind !== 'forced-fake') continue
      const fake = this.#fakeKey(s.file, text, edits, hit)
      for (const site of s.sites)
        if (site.outcome?.kind === 'converted' && site.fake === fake)
          site.outcome = skip('held by another cast', `${s.file}:${hit.line} ${hit.target}`)
    }
  }

  #fakeKey(file: string, text: string, edits: readonly Edit[], hit: InternalMockHit): string {
    const lines = text.split('\n')
    const at = lines.slice(0, hit.line).join('\n').length
    const start = originalOffset(edits, at)
    const line = start === null ? 0 : this.text(file).slice(0, start).split('\n').length
    return `${line} ${hit.code}`
  }

  /** Scan the file as it stands for its next cast that nobody tried yet. */
  #nextCast(s: FileState): void {
    s.attempt = null
    // The scan names one cast per object: without the ones already skipped it names the next that forces the same object.
    const skipped = s.sites.filter(x => x.outcome?.kind === 'skipped')
    const gone = skipped.flatMap(x => [...this.#attempt(s.file, x, 'bare', null).edits.values()])
    const edits = [...this.#editsOf(s.file), ...gone]
    const text = applyEdits(this.text(s.file), edits)
    const sf = ts.createSourceFile(s.file, text, ts.ScriptTarget.Latest, true)
    for (const hit of scanInternalMockHits(text, s.file)) {
      const [, type = '', line = ''] = /forced by `as (.*)` \(line (\d+)\)$/s.exec(hit.target) ?? []
      if (hit.kind !== 'forced-fake' || !BROWSER_TYPE.test(type)) continue
      const site = findNode(sf, isCast, c => {
        const at = sf.getLineAndCharacterOfPosition(c.type.getStart(sf)).line + 1
        const start = originalOffset(edits, c.type.getStart(sf))
        return (
          at === Number(line) &&
          c.type.getText(sf).replace(/\s+/g, ' ') === type &&
          start !== null &&
          !s.sites.some(x => x.start === start)
        )
      })
      const start = site === null ? null : originalOffset(edits, site.type.getStart(sf))
      if (start === null) continue
      const before = this.text(s.file).slice(0, start)
      const made: CastSite = {
        line: before.split('\n').length,
        type,
        start,
        fake: this.#fakeKey(s.file, text, edits, hit),
        outcome: null,
      }
      s.sites.push(made)
      s.attempt = this.#attempt(s.file, made, 'bare', null)
      return
    }
  }

  #attempt(file: string, site: CastSite, mode: Mode, bareSkip: Skip | null): Attempt {
    const sf = this.#source(this.#base, file)
    const cast = findNode(sf, isCast, c => c.type.getStart(sf) === site.start)
    if (cast === null) throw new Error(`${file}:${site.line}: the cast is gone`)
    let value: ts.Expression = cast.expression
    while (isCast(value)) value = value.expression
    const edits = new Map<string, Edit>()
    const add = (start: number, end: number, text: string): void => {
      const e = { file, start, end, text }
      edits.set(keyOf(e), e)
    }
    const declared = ts.isVariableDeclaration(cast.parent) ? cast.parent : null
    if (mode === 'bare') add(value.end, cast.end, '')
    else if (mode === 'probe') add(value.end, cast.end, ' as unknown')
    else {
      const type = this.#pickOf(cast.type, this.#membersOf(this.#base, value))
      if (declared !== null && declared.type === undefined) {
        add(declared.name.end, declared.name.end, `: ${type}`)
        add(value.end, cast.end, '')
      } else add(value.end, cast.end, ` satisfies ${type}`)
    }
    const { pos, end } = declared ?? cast
    return { site, mode, edits, bareSkip, bare: new Map(), own: [pos, end] }
  }

  #membersOf(program: ts.Program, e: ts.Expression): ReadonlySet<string> {
    const checker = program.getTypeChecker()
    const type = checker.getNonNullableType(checker.getTypeAtLocation(e))
    return new Set(checker.getPropertiesOfType(type).map(p => p.name))
  }

  /** `type` cut down to `members`, in the order it declares them; the members it does not have are left out. */
  #pickOf(type: ts.TypeNode, members: ReadonlySet<string>): string {
    const ref = browserRefIn(this.#base.getTypeChecker(), type) ?? type
    const checker = this.#base.getTypeChecker()
    const has = checker.getPropertiesOfType(checker.getTypeFromTypeNode(ref)).map(p => p.name)
    const kept = has.filter(m => members.has(m))
    const sf = type.getSourceFile()
    const pick =
      kept.length === has.length
        ? ref.getText(sf)
        : `Pick<${ref.getText(sf)}, ${kept.length === 0 ? 'never' : quoted(kept)}>`
    const [from, to] = [type.getStart(sf), type.end]
    return sf.text.slice(from, ref.getStart(sf)) + pick + sf.text.slice(ref.end, to)
  }

  /** What the compiler says about the attempt: nothing, more edits to make, or a reason to give up. */
  #judge(s: FileState): 'done' | readonly Edit[] | Skip {
    const attempt = s.attempt
    if (attempt === null) return 'done'
    const files = new Set([...attempt.edits.values()].map(e => e.file))
    for (const f of files)
      for (const i of this.#importers.get(f) ?? []) if (!isProduct(f)) files.add(i)
    const more = new Map<string, Edit>()
    let found = 0
    for (const file of files)
      for (const d of this.#newDiagnostics(file)) {
        found++
        const answer = this.#answer(file, d, file === s.file ? attempt.own : null)
        if ('kind' in answer) return answer
        for (const e of answer) more.set(keyOf(e), e)
      }
    if (found === 0) return 'done'
    const fresh = [...more.values()].filter(e => !attempt.edits.has(keyOf(e)))
    return fresh.length > 0 ? fresh : skip('not followed', 'the same error stays after the edit')
  }

  #advance(s: FileState, step: 'done' | readonly Edit[] | Skip): void {
    const a = s.attempt
    if (a === null) return
    if (a.mode === 'probe') {
      if (step === 'done') this.#stateType(s, a.site, null)
      else {
        a.site.outcome = { kind: 'converted', edits: new Map([...a.edits, ...a.bare]) }
        this.#nextCast(s)
      }
    } else if (step === 'done' && a.mode === 'bare') {
      const probe = this.#attempt(s.file, a.site, 'probe', null)
      const edits = new Map([...a.edits, ...probe.edits])
      s.attempt = { ...probe, edits, bare: a.edits }
    } else if (step === 'done') {
      a.site.outcome = { kind: 'converted', edits: a.edits }
      this.#nextCast(s)
    } else if (!('kind' in step)) for (const e of step) a.edits.set(keyOf(e), e)
    else if (a.mode === 'bare') this.#stateType(s, a.site, step)
    else {
      // The bare try names the function when the typed one only says that the object does not fit.
      const vague = step.reason === 'not followed' || step.reason === 'unread member'
      a.site.outcome = vague && a.bareSkip !== null ? a.bareSkip : step
      this.#nextCast(s)
    }
  }

  /** Try the object with its type written on it, unless it has no member that the type names. */
  #stateType(s: FileState, site: CastSite, bareSkip: Skip | null): void {
    const typed = this.#attempt(s.file, site, 'typed', bareSkip)
    if (![...typed.edits.values()].some(e => e.text.includes(', never>'))) {
      s.attempt = typed
      return
    }
    site.outcome =
      bareSkip ??
      skip('not followed', `${s.file}:${site.line} nothing checks it, and it names no member`)
    this.#nextCast(s)
  }

  /** The edits that answer one compile error, or why there are none. */
  #answer(file: string, d: ts.Diagnostic, own: Attempt['own'] | null): readonly Edit[] | Skip {
    const sf = this.#source(this.#program, file)
    const message = messageOf(d).split('\n')
    const last = (message.at(-1) ?? '').trim()
    const where = `${file}:${sf.getLineAndCharacterOfPosition(d.start ?? 0).line + 1}`
    if (IMPLICIT_ANY.has(d.code)) return skip('not followed', `${where} ${last}`)
    if (d.code === 2353) return skip('unread member', `${where} ${message[0] ?? ''}`)
    let node = nodeAt(sf, d.start ?? 0, d.length ?? 0)
    while (isTransparentExpressionWrapper(node.parent) && !isCast(node.parent)) node = node.parent
    const target = this.#targetOf(node, message)
    // No slot to shrink: the stand-in's own member is at fault, or the value went where nobody follows it.
    const at = originalOffset(this.#editsOf(file), d.start ?? 0)
    const inside = own !== null && at !== null && own[0] <= at && at < own[1]
    const lacks = /\bmissing\b/.test(last) ? 'incomplete member' : 'wrong member type'
    const unfit = skip(inside ? lacks : 'not followed', `${where} TS${d.code} ${last}`)
    if (target === null) return unfit
    const { decl, value } = target
    const checker = this.#program.getTypeChecker()
    const annotation = decl.type
    const ref = browserRefIn(checker, annotation)
    const members = value === null ? null : this.#membersOf(this.#program, value)
    if (ref === null) return unfit
    const declFile = this.#rel(ref.getSourceFile().fileName)
    const start = originalOffset(this.#editsOf(declFile), ref.getStart())
    const base = this.#source(this.#base, declFile)
    const baseRef =
      start === null
        ? null
        : findNode(base, ts.isTypeReferenceNode, n => n.getStart(base) === start)
    if (baseRef === null) return unfit
    const owner = ts.findAncestor(baseRef, isSlotDeclaration)
    const slot = owner === undefined ? null : this.#reads.slotOf(owner)
    if (slot === null || slot.ref !== baseRef) {
      // The declared type of a variable or of what a function returns: it is what the stand-in has.
      if (!this.#states.some(x => x.file === declFile))
        return skip(
          'whole type needed',
          `${placeOf(baseRef, this.#root)} returns the whole ${baseRef.getText()}: ${last}`,
        )
      if (members === null) return skip('not followed', `${where} ${last}`)
      return [this.#narrowTo(baseRef, members)]
    }
    return this.#shrink(slot, members, where)
  }

  #narrowTo(ref: ts.TypeReferenceNode, members: ReadonlySet<string>): Edit {
    const file = this.#rel(ref.getSourceFile().fileName)
    return { file, start: ref.getStart(), end: ref.end, text: this.#pickOf(ref, members) }
  }

  /** Shrink a slot, and every slot its value goes on to, to what is read there. */
  #shrink(slot: Slot, has: ReadonlySet<string> | null, where: string): readonly Edit[] | Skip {
    const needs = this.#reads.needs(slot)
    const at = placeOf(slot.decl, this.#root)
    const type = slot.ref.getText()
    const [whole] = needs.whole
    if (whole !== undefined) return skip('whole type needed', `${at} takes ${type}: ${whole}`)
    if (needs.members.size === 0) return skip('not followed', `${at} reads no member of ${type}`)
    const checker = this.#base.getTypeChecker()
    const declared = checker.getTypeFromTypeNode(slot.ref)
    const required = checker
      .getPropertiesOfType(declared)
      .filter(p => (p.flags & ts.SymbolFlags.Optional) === 0 && needs.members.has(p.name))
      .map(p => p.name)
    const missing = has === null ? [] : required.filter(m => !has.has(m))
    if (missing.length > 0)
      return skip('missing member', `${at} reads ${quoted(missing)} of ${type} (from ${where})`)
    const edits = [...needs.slots].map(([s, members]) => this.#narrowTo(s.ref, members))
    const outside = edits.filter(e => !this.#mayEdit(e.file))
    return outside.length === 0
      ? edits
      : skip('outside --narrow', outside.map(e => this.#wouldBe(e)).join('; '))
  }

  #wouldBe(e: Edit): string {
    const line = this.text(e.file).slice(0, e.start).split('\n').length
    return `${e.file}:${line} would be ${e.text}`
  }

  #mayEdit(file: string): boolean {
    return (
      this.#states.some(s => s.file === file) ||
      (this.#narrow.some(p => file.startsWith(p)) && !this.#kernel.has(file))
    )
  }

  /** The declaration whose type the value at `node` does not fit, and that value. */
  #targetOf(
    node: ts.Node,
    message: readonly string[],
  ): { decl: ts.Node & { type?: ts.TypeNode }; value: ts.Expression | null } | null {
    const checker = this.#program.getTypeChecker()
    const p = node.parent
    let decl: ts.Node | undefined
    let value: ts.Expression | null = null
    if (ts.isReturnStatement(node)) {
      decl = ts.findAncestor(node, ts.isFunctionLike)
      value = node.expression ?? null
    } else if (ts.isVariableDeclaration(p) && p.name === node) {
      decl = p
      value = p.initializer ?? null
    } else if (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) {
      const type = checker.getContextualType(p.parent)
      decl = type === undefined ? undefined : propertyOf(checker, type, p.name)?.valueDeclaration
      value = ts.isPropertyAssignment(p) ? p.initializer : p.name
    } else if (ts.isCallExpression(p) || ts.isNewExpression(p)) {
      decl = parameterFor(checker, p, node)?.valueDeclaration
      value = ts.isExpression(node) ? node : null
    } else if (ts.isArrowFunction(p) && p.body === node) {
      decl = p
      value = ts.isExpression(node) ? node : null
    } else if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      decl = checker.getSymbolAtLocation(p.left)?.valueDeclaration
      value = p.right
    }
    if (decl === undefined || !('type' in decl)) return null
    // `The types of 'a.b' are incompatible`: the place is a field further in.
    const typed = decl as ts.Node & { type?: ts.TypeNode }
    if (browserRefIn(checker, typed.type) !== null || typed.type === undefined || value === null)
      return { decl: typed, value }
    let type = checker.getTypeFromTypeNode(typed.type)
    let field: ts.Declaration | undefined
    for (const line of message) {
      const path = /^\s*(?:Types of property|The types of) '([\w$.]+)' are incompatible/.exec(line)
      for (const name of path?.[1]?.split('.') ?? []) {
        const symbol = checker.getPropertyOfType(checker.getNonNullableType(type), name)
        if (symbol === undefined) return { decl: typed, value: null }
        field = symbol.valueDeclaration
        type = checker.getTypeOfSymbol(symbol)
        if (isSlotDeclaration(field) && browserRefIn(checker, field.type) !== null)
          return { decl: field, value: null }
      }
    }
    return { decl: typed, value: null }
  }

  /** Give a file its old text back: every cast that edits it is undone. */
  undo(file: string, detail: string): void {
    for (const s of this.#states)
      for (const site of s.sites)
        if (
          site.outcome?.kind === 'converted' &&
          [...site.outcome.edits.values()].some(e => e.file === file)
        )
          site.outcome = { kind: 'undone', detail }
  }

  /** `file` does not compile: undo it, or else the edited files it imports. */
  undoFor(file: string, edited: Iterable<string>, detail: string): void {
    const all = [...edited]
    const near = all.includes(file)
      ? [file]
      : all.filter(f => this.#importers.get(f)?.includes(file) === true)
    for (const f of near) this.undo(f, detail)
  }

  /** The final text of every edited file, without the ones whose JavaScript or types do not hold. */
  async settle(): Promise<ReadonlyMap<string, string>> {
    for (;;) {
      const texts = new Map<string, string>()
      const faults: [string, string][] = []
      for (const [file, edits] of Map.groupBy(this.edits(), e => e.file)) {
        const old = this.text(file)
        const text = await formatLike(
          old,
          withoutUnusedTypes(file, old, applyEdits(old, edits)),
          file,
        )
        texts.set(file, text)
        if ((await javascriptOf(old)) !== (await javascriptOf(text)))
          faults.push([file, `${file}: its JavaScript changed`])
      }
      this.#compile([], texts)
      for (const file of texts.keys())
        for (const f of new Set([file, ...(this.#importers.get(file) ?? [])])) {
          const [d] = this.#newDiagnostics(f)
          if (d !== undefined) faults.push([file, `${f} does not type-check: ${messageOf(d)}`])
        }
      if (faults.length === 0) return texts
      for (const [file, detail] of faults) this.undo(file, detail)
    }
  }
}

const isTestFile = (f: string): boolean => /\.test\.m?ts$/.test(f)
const isProduct = (f: string): boolean => f.startsWith('src/')

function kernelFiles(root: string): ReadonlySet<string> {
  const path = join(root, 'scripts/kernel-manifest.json')
  if (!existsSync(path)) return new Set()
  const { files } = JSON.parse(readFileSync(path, 'utf8')) as { files?: unknown }
  if (!Array.isArray(files)) throw new Error(`${path}: files[] is not an array`)
  return new Set(files.map(String))
}

function report(states: readonly FileState[], changed: ReadonlyMap<string, string>): void {
  const reasons = new Map<string, number>()
  let converted = 0
  let total = 0
  for (const s of states)
    for (const site of s.sites) {
      const o = site.outcome
      if (o === null) continue
      total++
      const at = `${s.file}:${site.line} as ${site.type}`
      if (o.kind === 'converted') {
        converted++
        console.log(`${at}: converted`)
        continue
      }
      const reason = o.kind === 'undone' ? 'undone' : o.reason
      reasons.set(reason, (reasons.get(reason) ?? 0) + 1)
      console.log(`${at}: skipped (${reason}): ${o.detail}`)
    }
  for (const f of changed.keys()) console.log(`changed: ${f}`)
  console.log(`${TAG}: ${total} cast(s), ${converted} converted, ${total - converted} left`)
  for (const [reason, n] of reasons) console.log(`  ${n} ${reason}`)
}

function readArgs(argv: readonly string[]) {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      'dry-run': { type: 'boolean' },
      write: { type: 'boolean' },
      root: { type: 'string' },
      narrow: { type: 'string', multiple: true },
    },
  })
  const root = resolve(values.root ?? process.cwd())
  if (values['dry-run'] === true && values.write === true)
    throw new Error('--dry-run and --write exclude each other')
  if (positionals.length === 0) throw new Error('name at least one test file')
  const files = positionals.map(f => (f === '' ? '' : relative(root, resolve(root, f))))
  for (const f of files)
    if (!/^tests\/.*\.m?ts$/.test(f) || !existsSync(join(root, f)))
      throw new Error(`not a file under tests/: '${f}'`)
  return {
    root,
    files: [...new Set(files)],
    narrow: values.narrow ?? ['src/'],
    write: values.write === true,
  }
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  try {
    const { root, files, narrow, write } = readArgs(argv)
    const run = new Uncast(root, files, narrow)
    const states = run.convert()
    let texts = await run.settle()
    if (write) {
      const put = (now: ReadonlyMap<string, string>, was: ReadonlyMap<string, string>): void => {
        for (const f of was.keys()) if (!now.has(f)) writeFileSync(join(root, f), run.text(f))
        for (const [f, text] of now) writeFileSync(join(root, f), text)
      }
      const before = projectErrors(root)
      put(texts, new Map())
      for (;;) {
        const red = [...projectErrors(root)].filter(([f, e]) => e.n > (before.get(f)?.n ?? 0))
        for (const [f, e] of red)
          run.undoFor(f, texts.keys(), `${f} does not type-check: ${e.first}`)
        if (red.length > 0) {
          const compiled = await run.settle()
          if (compiled.size === texts.size) {
            put(new Map(), texts)
            throw new Error(`nothing written: ${red[0]?.[0]}: ${red[0]?.[1].first}`)
          }
          put(compiled, texts)
          texts = compiled
          continue
        }
        // The tests/ui suites start a real browser: they run in the browser tier only.
        const ran = [...texts.keys()].filter(f => isTestFile(f) && !f.startsWith('tests/ui/'))
        const failed = await failingTests(root, ran)
        if (failed.length === 0) break
        for (const f of failed) run.undo(f, `${f} fails`)
        const kept = await run.settle()
        put(kept, texts)
        texts = kept
      }
    }
    report(states, texts)
    return states.some(s => s.sites.some(x => x.outcome?.kind === 'undone')) ? 1 : 0
  } catch (err) {
    console.error(`${TAG}: ${(err as Error).message}`)
    return 2
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = await main()
