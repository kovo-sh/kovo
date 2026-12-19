/**
 * Polyglot syntax IR contract (C61 Wave 0a): the frozen, type-only shape every non-TypeScript source file lowers to
 * once a grammar parser has run. Consumers (the policy unit parser, the Go route-table binder) read THIS plain-JS
 * structure; no parser tree / node handle ever crosses the seam, so the lowering can swap grammars or move off-thread
 * without touching a consumer.
 *
 * Contract rules (pinned by `tests/polyglot-ir-contract.test.ts`):
 *   - type-only: zero runtime value exports and zero imports (the IR depends on nothing, everything depends on it);
 *   - vocabulary-free: node kinds name language syntax only, never a framework, principal, or authorization concept;
 *     labels a consumer attaches (e.g. middleware labels) are opaque caller-supplied strings;
 *   - every variant set is a closed `kind` discriminated union, so consumers switch exhaustively with `assertNever`;
 *   - absent values are explicit `null`, never optional `?` members (see `.agents/rules/seam-port-adts.md`).
 */

/** Languages the polyglot lowering covers (TypeScript / JavaScript stay on the TypeScript compiler path). */
export type SyntaxLang = 'go' | 'python' | 'ruby' | 'java' | 'php' | 'csharp' | 'rust'

/**
 * Source range of one lowered node. Offsets are UTF-16 code-unit indices into the decoded file text (`text.slice`
 * compatible, end exclusive); lines and columns are 1-based, columns counted in UTF-16 code units.
 */
export interface Span {
  readonly startOffset: number
  readonly endOffset: number
  readonly startLine: number
  readonly endLine: number
  readonly startCol: number
  readonly endCol: number
}

/**
 * A grammar subtree the lowering does not model: kept as its grammar node-type name + span, never dropped silently.
 * Consumers fail closed on it: an `Opaque` node (an unlowered `switch` / `select` / `match` / `case`, an `ERROR` subtree)
 * never proves the control flow it may hide (an exit, a branch, a call, or the absence of one).
 */
export interface Opaque {
  readonly kind: 'opaque'
  /** Grammar node-type name as the parser reports it (e.g. a comprehension or pattern node). */
  readonly grammarType: string
  readonly span: Span
}

// ---- expressions ----------------------------------------------------------------------------------------------

/** One call / annotation argument; `name` is the keyword for keyword / named arguments, else `null`. */
export interface Arg {
  readonly name: string | null
  /** True for spread / splat arguments (`*args`, `**kw`, `...$xs`, `params` arrays). */
  readonly spread: boolean
  readonly value: Expr
  readonly span: Span
}

/** One interpolated-string segment: literal text or an embedded expression. */
export type TemplatePart =
  | { readonly kind: 'text'; readonly value: string }
  | { readonly kind: 'expr'; readonly expr: Expr }

/** One key/value entry of a map / dict / hash / associative-array literal. */
export interface MapEntry {
  readonly key: Expr
  readonly value: Expr
  readonly span: Span
}

/** One formal parameter (function, method, lambda, or closure). */
export interface Param {
  readonly name: string
  /** Declared type exactly as written (whitespace-normalized), else `null`. */
  readonly typeText: string | null
  readonly defaultValue: Expr | null
  readonly annotations: readonly Annotation[]
  readonly span: Span
}

export type Expr =
  | { readonly kind: 'ident'; readonly name: string; readonly span: Span }
  /** `obj.prop`, `obj->prop`, `Obj::prop`, `obj?.prop` — the access operator is syntax, not semantics. */
  | {
      readonly kind: 'member'
      readonly object: Expr
      readonly property: string
      readonly span: Span
    }
  | { readonly kind: 'index'; readonly object: Expr; readonly index: Expr; readonly span: Span }
  | {
      readonly kind: 'call'
      readonly callee: Expr
      readonly args: readonly Arg[]
      readonly span: Span
    }
  /** Constructor call (`new T(...)`, `T.new(...)` stays a `call`): `typeText` is the constructed type as written. */
  | {
      readonly kind: 'new'
      readonly typeText: string
      readonly args: readonly Arg[]
      readonly span: Span
    }
  /** Non-interpolated string literal; `value` is the cooked (escape-decoded) text. */
  | { readonly kind: 'string'; readonly value: string; readonly span: Span }
  | { readonly kind: 'template'; readonly parts: readonly TemplatePart[]; readonly span: Span }
  /** Ruby / PHP-style symbol or atom literal (`:name`). */
  | { readonly kind: 'symbol'; readonly name: string; readonly span: Span }
  /** Numeric literal kept as written (radix / suffix preserved; consumers parse when they need the value). */
  | { readonly kind: 'number'; readonly raw: string; readonly span: Span }
  | { readonly kind: 'bool'; readonly value: boolean; readonly span: Span }
  | { readonly kind: 'null'; readonly span: Span }
  | { readonly kind: 'list'; readonly items: readonly Expr[]; readonly span: Span }
  | { readonly kind: 'map'; readonly entries: readonly MapEntry[]; readonly span: Span }
  | { readonly kind: 'unary'; readonly op: string; readonly operand: Expr; readonly span: Span }
  | {
      readonly kind: 'binary'
      readonly op: string
      readonly left: Expr
      readonly right: Expr
      readonly span: Span
    }
  /** Anonymous function: lambda, closure, func literal, block (`do |x| ... end`), arrow function. */
  | {
      readonly kind: 'func'
      readonly params: readonly Param[]
      readonly body: readonly Stmt[]
      readonly span: Span
    }
  | Opaque

// ---- annotations & declarations ---------------------------------------------------------------------------------

/**
 * Declaration metadata written in the source: Java / PHP annotations and attributes, C# attributes, Python decorators.
 * `name` is the dotted / qualified path exactly as written (`a.b.C`, `A\B\C`), without the sigil.
 */
export interface Annotation {
  readonly name: string
  readonly args: readonly Arg[]
  readonly span: Span
}

/** Structural form of a type declaration as the language spells it. */
export type TypeForm = 'class' | 'struct' | 'interface' | 'enum' | 'record' | 'trait' | 'module'

export type Decl =
  | {
      readonly kind: 'function'
      readonly name: string
      /** Method receiver (Go `func (r *T) M()`), else `null`; enclosing-type methods live in `type.members`. */
      readonly receiver: Param | null
      readonly params: readonly Param[]
      readonly annotations: readonly Annotation[]
      /** Declared modifiers as written (`static`, `public`, `async`, ...), in source order. */
      readonly modifiers: readonly string[]
      /** `null` for bodiless declarations (interface / abstract / extern methods). */
      readonly body: readonly Stmt[] | null
      readonly nameSpan: Span
      readonly span: Span
    }
  | {
      readonly kind: 'type'
      readonly form: TypeForm
      readonly name: string
      /** Superclasses / implemented interfaces / included modules / embedded types, as written. */
      readonly bases: readonly Expr[]
      readonly annotations: readonly Annotation[]
      readonly modifiers: readonly string[]
      readonly members: readonly Decl[]
      /**
       * Statement-position children of the body, in source order (Ruby class-body calls, Python class-body statements,
       * Java static initializers). The same children stay `Opaque` entries in `members`; walkers never descend
       * into `bodyStmts` unless they ask for class-body statements.
       */
      readonly bodyStmts: readonly Stmt[]
      readonly nameSpan: Span
      readonly span: Span
    }
  /** Field, property, struct field, class attribute, or module-level variable / constant declaration. */
  | {
      readonly kind: 'variable'
      readonly name: string
      readonly typeText: string | null
      readonly value: Expr | null
      readonly annotations: readonly Annotation[]
      readonly modifiers: readonly string[]
      /** Raw struct-tag text (Go), else `null`. */
      readonly tagText: string | null
      readonly nameSpan: Span
      readonly span: Span
    }
  | Opaque

// ---- statements -----------------------------------------------------------------------------------------------

export type Stmt =
  | { readonly kind: 'expr'; readonly expr: Expr; readonly span: Span }
  /** Assignment or short declaration (`x := e`, `x = e`, `var x = e`); `declares` is true when it introduces names. */
  | {
      readonly kind: 'assign'
      readonly targets: readonly Expr[]
      readonly value: Expr
      readonly declares: boolean
      readonly span: Span
    }
  | { readonly kind: 'return'; readonly value: Expr | null; readonly span: Span }
  | {
      readonly kind: 'if'
      readonly test: Expr
      readonly then: readonly Stmt[]
      readonly otherwise: readonly Stmt[]
      readonly span: Span
    }
  /** Any loop form (`for`, `while`, `foreach`, `each` block lowered as a loop); `head` is the iteration header. */
  | {
      readonly kind: 'loop'
      readonly head: Expr | null
      readonly body: readonly Stmt[]
      readonly span: Span
    }
  /** `try` / `begin...rescue`: catch / rescue / except clause bodies flattened in source order. */
  | {
      readonly kind: 'try'
      readonly body: readonly Stmt[]
      readonly handlers: readonly (readonly Stmt[])[]
      readonly finalizer: readonly Stmt[]
      readonly span: Span
    }
  | { readonly kind: 'throw'; readonly value: Expr | null; readonly span: Span }
  /** Nested declaration in statement position (local function, local class, Go `var` block entry). */
  | { readonly kind: 'decl'; readonly decl: Decl; readonly span: Span }
  | Opaque

// ---- file-level facts -------------------------------------------------------------------------------------------

/** One imported name: `from m import a as b`, `use A\B as C`, `import x "pkg"`. */
export interface ImportedName {
  readonly name: string
  readonly alias: string | null
}

/** One import / require / use / using directive. */
export interface ImportFact {
  /** Module path / namespace / package exactly as written, unquoted. */
  readonly source: string
  /** Whole-module alias (`import x "pkg"`, `import m as n`, `using A = B`), else `null`. */
  readonly alias: string | null
  readonly names: readonly ImportedName[]
  /** `from m import *`, `import a.b.*`, Go dot-import. */
  readonly wildcard: boolean
  readonly span: Span
}

export type ConstValue =
  | { readonly kind: 'string'; readonly value: string }
  | { readonly kind: 'number'; readonly raw: string }
  | { readonly kind: 'bool'; readonly value: boolean }

/** A file-scope (or type-scope) binding whose literal value is statically known at its single assignment. */
export interface ConstFact {
  readonly name: string
  /** Enclosing type name for type-scoped constants, else `null`. */
  readonly scope: string | null
  readonly value: ConstValue
  readonly span: Span
}

// ---- files & cache ----------------------------------------------------------------------------------------------

/**
 * Content key of the run-scoped parse cache: one parse per (realpath, content) pair per run, shared by every
 * consumer. `byteLength` + `sha256` (lowercase hex of the raw bytes) make a stale entry unrepresentable.
 */
export interface SyntaxCacheKey {
  readonly realpath: string
  readonly byteLength: number
  readonly sha256: string
}

export interface ParsedSyntaxFile {
  readonly kind: 'parsed'
  readonly lang: SyntaxLang
  /** Repo-relative path (the same `rel` the source index uses). */
  readonly rel: string
  readonly key: SyntaxCacheKey
  /** Go package / Java package / C# or PHP namespace / Ruby enclosing module path, else `null`. */
  readonly namespace: string | null
  readonly imports: readonly ImportFact[]
  readonly consts: readonly ConstFact[]
  readonly decls: readonly Decl[]
  /** Module-level executable statements (Python / Ruby / PHP top-level code); empty for Go / Java / C#. */
  readonly topLevel: readonly Stmt[]
  /** Recovered parse-error regions: the file still lowered, but these spans carry no structure. */
  readonly errorSpans: readonly Span[]
}

/** Why a file has no syntax IR. Every variant carries enough detail for truncation / fault telemetry. */
export type UnparsedSyntaxFile =
  | {
      readonly kind: 'unparsed'
      readonly reason: 'unsupported_language'
      readonly rel: string
      /** File extension as indexed (with the leading dot), so coverage gaps are countable per language. */
      readonly ext: string
    }
  | {
      readonly kind: 'unparsed'
      readonly reason: 'budget_exceeded'
      readonly rel: string
      readonly lang: SyntaxLang
      /** Registered budget identifier (`src/server/run-safety-budgets.ts`) that bounded this file. */
      readonly budgetId: string
      readonly limit: number
      readonly observed: number
    }
  | {
      readonly kind: 'unparsed'
      readonly reason: 'parse_fault'
      readonly rel: string
      readonly lang: SyntaxLang
      readonly key: SyntaxCacheKey
      /** Exact parser / runtime error message (never swallowed). */
      readonly message: string
    }

export type SyntaxFile = ParsedSyntaxFile | UnparsedSyntaxFile

/** Source handle a parse host lowers: the indexed relative path, its resolved realpath, and its decoded text. */
export interface SyntaxSourceRef {
  readonly rel: string
  readonly realpath: string
  readonly text: string
}

// ---- frozen consumer seams (Wave 2 implements against these) ------------------------------------------------------

/**
 * Syntax capability the policy unit parser host gains in Wave 2 (`PolicyUnitParseHost` member): the run-scoped,
 * content-keyed parse cache. Synchronous because the unit parser is; grammar initialization happens before the run.
 */
export interface PolicyUnitSyntaxHost {
  readonly syntaxOf: (source: SyntaxSourceRef) => SyntaxFile
}

/**
 * Structural mirror of the extractor's handler-unit guard (only the fields Go route binding reads / writes). Field
 * names match the extractor's `Guard` so its units satisfy this shape; values stay opaque caller-supplied labels.
 */
export interface SyntaxUnitGuardShape {
  readonly kind: string
  roles: string[]
  readonly line: number
  readonly text: string
}

/** Structural mirror of the extractor's handler unit (only the fields Go route binding reads / writes). */
export interface SyntaxUnitShape {
  readonly name: string
  readonly lang: string
  readonly file: string
  readonly start: number
  handlerLike: boolean
  routeHint?: string
  guards: SyntaxUnitGuardShape[]
}

/**
 * Caller-supplied labeler for one middleware expression in a Go route registration (the extractor's own grammar);
 * returns opaque labels, empty when the expression requires none. The IR never interprets the labels.
 */
export type GoMiddlewareLabeler = (middleware: Expr, file: ParsedSyntaxFile) => readonly string[]
/** Caller-supplied predicate: true when one camelCase word is a lower-ladder label of the caller's vocabulary. */
export type GoLowerLabel = (word: string) => boolean

/** AST-native Go route-table consumer (`policy-go-routes.ts` Wave 2 surface): same contract, syntax IR input. */
export interface GoRouteSyntaxConsumer {
  readonly applyGoRouteTable: <U extends SyntaxUnitShape>(
    units: readonly U[],
    files: readonly SyntaxFile[],
    labelsOf: GoMiddlewareLabeler,
    lowerLabel: GoLowerLabel,
  ) => Set<U>
  readonly goRouteSiblingReads: <U extends SyntaxUnitShape>(
    group: readonly U[],
    guarded: readonly U[],
    bound: ReadonlySet<U>,
  ) => Set<U>
}
