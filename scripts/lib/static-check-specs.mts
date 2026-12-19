/**
 * The static-check registry's pure spec layer, shared by the runner (`scripts/run-static-checks.ts`), its callers
 * (pre-enqueue ratchets, the dispatcher's pre-R3-05 gate, the gate check memo), and the test-impact graph.
 *
 * Zero dynamic imports and zero I/O: importing a spec helper never makes a caller depend on the check scripts the
 * runner loads. The registry (`scripts/worker-gate.sh`: `static_check "label" node scripts/check-x.ts ...`) is the
 * single authoritative check list; `registryCheckScripts` reads the scripts it can name, for the graph's
 * `registry` dynamic-import resolution (`scripts/lib/test-impact-opaque.mts`).
 */

export interface StaticCheckSpec {
  label: string
  script: string
  args: string[]
}

/** `worker-gate.sh --print-static-checks` only declares the registry (no checks run). */
export const GATE_SPECS_TIMEOUT_MS = 60_000

/** Parse the gate's static-check TSV (`label\tnode\tscript\targs...`). Throws on malformed lines. */
export function parseStaticCheckSpecs(tsv: string): StaticCheckSpec[] {
  const specs: StaticCheckSpec[] = []
  const lines = tsv.split(/\r?\n/)
  for (let n = 0; n < lines.length; n += 1) {
    const line = lines[n]!
    if (!line.trim()) continue
    const [label, cmd, script, ...args] = line.split('\t')
    if (!label || cmd !== 'node' || !script) {
      throw new Error(
        `static-check spec line ${n + 1} must be 'label<TAB>node<TAB>script[<TAB>arg]...': ${JSON.stringify(line)}`,
      )
    }
    specs.push({ label, script, args })
  }
  return specs
}

/** Short id used by `--only`: the script basename without extension (`check-unwired`). */
export function specId(spec: Pick<StaticCheckSpec, 'script'>): string {
  const base = spec.script.split('/').pop() ?? spec.script
  return base.replace(/\.[cm]?[jt]s$/, '')
}

/**
 * `--require` floor: the required command prefixes (`node scripts/check-x.ts --base`) that no declared spec's
 * command line (`node <script> <args...>`) equals or extends at a word boundary.
 */
export function missingRequiredChecks(
  specs: readonly StaticCheckSpec[],
  required: readonly string[],
): string[] {
  const lines = specs.map(s => ['node', s.script, ...s.args].join(' '))
  return required.filter(req => !lines.some(line => line === req || line.startsWith(`${req} `)))
}

/** True when a check script can run in-process (exports a top-level `main`). */
export function supportsInProcess(source: string): boolean {
  return /^export\s+(?:async\s+)?function\s+main\s*\(/m.test(source)
}

/** A registry shell file (`scripts/worker-gate.sh`, `scripts/lib/gate-*.sh`) and its text. */
export type RegistryText = { readonly file: string; readonly text: string }

/**
 * The scripts the registry can hand the runner, over EVERY branch of its shell text (whatever `SCOPE_MODE`,
 * `PREBUILD_BG`, `--with-unwired`, or a fixture flag selects at runtime). `unresolved` names the first site the scan
 * cannot bound: a `static_check` whose script word (word 3: label, command, script) is not a literal once a
 * single-assignment literal array (`CMD=(node scripts/x.ts)`, used as `"${CMD[@]}"`) is spliced in, a word before it
 * that may split (an unquoted expansion), or a spec-list write that is neither `static_check`'s own append nor a
 * reorder/filter of existing specs (helper arrays filled only from `"${STATIC_SPECS[i]}"` elements).
 */
export type RegistryCheckScripts =
  | { readonly kind: 'resolved'; readonly scripts: readonly string[] }
  | { readonly kind: 'unresolved'; readonly site: string }

/** A shell word: `raw` source slice, `text` with quotes removed, `literal` (no expansion), `splits` (unquoted one). */
type Word = {
  readonly raw: string
  readonly text: string
  readonly literal: boolean
  readonly splits: boolean
}
type Op = { readonly op: string }
type Token = Word | Op

const SPEC_LIST = 'STATIC_SPECS'
const isOp = (t: Token | undefined): t is Op => t !== undefined && 'op' in t
const SPLICE_RE = /^"\$\{([A-Za-z_]\w*)\[@\](?::[^}"]*)?\}"$/
const ELEMENT_RE = new RegExp(`^"\\$\\{${SPEC_LIST}\\[[^\\]"]+\\]\\}"$`)
const ASSIGN_RE = /^([A-Za-z_]\w*)(\[[^=]*\])?(\+?)=(.*)$/s
const OPERATORS = ['&&', '||', ';;', '>>', '<<', '>&', '<&']

/** POSIX-shell words and control operators of one logical line (comments dropped). */
function shellTokens(line: string): Token[] {
  const out: Token[] = []
  let i = 0
  while (i < line.length) {
    const c = line[i]!
    if (c === ' ' || c === '\t') i++
    else if (c === '#') break
    else if (';&|()<>'.includes(c)) {
      const op = OPERATORS.find(o => line.startsWith(o, i)) ?? c
      out.push({ op })
      i += op.length
    } else {
      const start = i
      let text = ''
      let literal = true
      let splits = false
      while (i < line.length && !' \t;&|()<>'.includes(line[i]!)) {
        const ch = line[i]!
        if (ch === "'" || ch === '"') {
          let j = i + 1
          while (j < line.length && line[j] !== ch) {
            if (ch === '"' && line[j] === '\\') j++
            else if (ch === '"' && (line[j] === '$' || line[j] === '`')) literal = false
            j++
          }
          if (j >= line.length) splits = true // unterminated: never a bounded word
          text += line.slice(i + 1, j)
          i = j + 1
        } else if (ch === '\\') {
          text += line[i + 1] ?? ''
          i += 2
        } else {
          if ('$`*?[{'.includes(ch)) splits = true
          text += ch
          i++
        }
      }
      out.push({ raw: line.slice(start, i), text, literal: literal && !splits, splits })
    }
  }
  return out
}

/** Every script the `static_check` sites of `registry` can name; see RegistryCheckScripts. */
export function registryCheckScripts(registry: readonly RegistryText[]): RegistryCheckScripts {
  const lines = registry.flatMap(({ file, text }) =>
    text
      .replace(/\\\r?\n/g, ' ')
      .split(/\r?\n/)
      .map((line, n) => ({ at: `${file}:${n + 1}`, tokens: shellTokens(line) })),
  )
  type Write = { at: string; name: string; append: boolean; values: readonly Word[] | null }
  const writes: Write[] = []
  const bare = new Map<string, string[]>()
  for (const { at, tokens } of lines) {
    for (let k = 0; k < tokens.length; k++) {
      const t = tokens[k]!
      if (isOp(t)) continue
      const m = ASSIGN_RE.exec(t.raw)
      if (!m) {
        bare.set(t.text, [...(bare.get(t.text) ?? []), at])
        continue
      }
      const [name, index, plus, value] = [m[1]!, m[2], m[3], m[4]!]
      const open = tokens[k + 1]
      if (value !== '' || index !== undefined || !isOp(open) || open.op !== '(') {
        // `name=word` / `name[i]=word`: one value (a scalar or one element).
        writes.push({ at, name, append: plus === '+', values: [{ ...t, raw: value }] })
        continue
      }
      const close = tokens.findIndex((x, j) => j > k + 1 && isOp(x) && x.op === ')')
      const body = tokens.slice(k + 2, close < 0 ? tokens.length : close)
      writes.push({
        at,
        name,
        append: plus === '+',
        values: close < 0 || body.some(isOp) ? null : (body as Word[]),
      })
      k = close < 0 ? tokens.length : close
    }
  }
  const writesOf = (name: string): Write[] => writes.filter(w => w.name === name)
  // The spec list: one append (`static_check`'s own) plus reorder/filter passes over helper arrays whose every write
  // is empty or a `"${STATIC_SPECS[i]}"` element; a helper's `mapfile`/`read -a` source must expand the list itself.
  const appends = writesOf(SPEC_LIST).filter(w => w.append)
  if (appends.length !== 1)
    return {
      kind: 'unresolved',
      site: `${appends.length} ${SPEC_LIST} appends (only static_check may append)`,
    }
  const listBare = bare.get(SPEC_LIST)
  if (listBare)
    return { kind: 'unresolved', site: `${listBare[0]}: bare ${SPEC_LIST} (read -a / mapfile)` }
  const helperFed = (name: string): string | null => {
    for (const w of writesOf(name)) if (!w.values?.every(v => ELEMENT_RE.test(v.raw))) return w.at
    for (const at of bare.get(name) ?? []) {
      const line = lines.find(l => l.at === at)!
      const declares = line.tokens.some(x => !isOp(x) && /^(?:local|declare)$/.test(x.text))
      const fromList = line.tokens.some(x => !isOp(x) && x.raw.includes(`\${${SPEC_LIST}[@]}`))
      if (!declares && !fromList) return at
    }
    return null
  }
  for (const w of writesOf(SPEC_LIST)) {
    if (w.append) continue
    if (!w.values) return { kind: 'unresolved', site: `${w.at}: ${SPEC_LIST} rewrite` }
    for (const v of w.values) {
      const helper = SPLICE_RE.exec(v.raw)?.[1]
      const bad = helper === undefined ? w.at : helper === SPEC_LIST ? null : helperFed(helper)
      if (bad) return { kind: 'unresolved', site: `${w.at}: ${SPEC_LIST} rewrite (${bad})` }
    }
  }
  /** A literal array assigned exactly once and never otherwise written or named bare (`read -a`, `mapfile`). */
  const literalArray = (name: string): readonly Word[] | null => {
    const ws = writesOf(name)
    const values = ws.length === 1 && !ws[0]!.append ? ws[0]!.values : null
    return values?.every(v => v.literal) && !bare.has(name) ? values : null
  }
  const scripts = new Set<string>()
  for (const { at, tokens } of lines) {
    for (let k = 0; k < tokens.length; k++) {
      const t = tokens[k]!
      const next = tokens[k + 1]
      if (isOp(t) || t.text !== 'static_check' || (isOp(next) && next.op === '(')) continue // the definition
      const args: Word[] = []
      // Only words 1-3 (label, command, script) matter: later ones are the check's own arguments.
      for (let j = k + 1; j < tokens.length && !isOp(tokens[j]) && args.length < 3; j++) {
        const a = tokens[j] as Word
        const name = SPLICE_RE.exec(a.raw)?.[1]
        const spliced = name === undefined ? [a] : literalArray(name)
        if (!spliced) return { kind: 'unresolved', site: `${at}: "\${${name}[@]}"` }
        args.push(...spliced)
      }
      const early = args.slice(0, 3).findIndex(a => a.splits)
      if (early >= 0)
        return { kind: 'unresolved', site: `${at}: word ${early + 1} ${args[early]!.raw}` }
      const script = args[2]
      if (args.length < 2) return { kind: 'unresolved', site: `${at}: no command` }
      if (script && !script.literal)
        return { kind: 'unresolved', site: `${at}: script word ${script.raw}` }
      if (script) scripts.add(script.text)
    }
  }
  return { kind: 'resolved', scripts: [...scripts].sort() }
}
