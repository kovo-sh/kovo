/**
 * PHP grammar spec (C61 Wave 1a): the `tree-sitter-php` node-kind and field names the polyglot lowering reads,
 * grouped by the syntactic category they lower to in `../polyglot-ir.ts`. Pure grammar data: every string below is a
 * node kind, field name, or keyword token of the pinned `@vscode/tree-sitter-wasm` grammar (pinned by
 * `tests/polyglot-specs-grammar-validity.test.ts`); no framework, library, or authorization vocabulary. The language
 * runtime facts the grammar leaves as plain names (exit constructs, the closed superglobal set) live here too.
 *
 * `exit(...)` parses as `exit_statement`; its alias `die(...)` parses as an ordinary `function_call_expression`.
 */
import type { Expr, SyntaxLang } from '../polyglot-ir.ts'

export const PHP_SYNTAX_SPEC = {
  lang: 'php' satisfies SyntaxLang,
  grammar: 'php',
  root: 'program',
  kinds: {
    comment: ['comment'],
    namespace: ['namespace_definition'],
    import: [
      'namespace_use_declaration',
      'namespace_use_clause',
      'include_expression',
      'include_once_expression',
      'require_expression',
      'require_once_expression',
    ],
    constant: ['const_declaration', 'const_element', 'enum_case'],
    function: ['function_definition', 'method_declaration'],
    typeDeclaration: [
      'class_declaration',
      'interface_declaration',
      'trait_declaration',
      'enum_declaration',
    ],
    variable: ['property_declaration', 'property_element', 'assignment_expression'],
    parameter: ['simple_parameter', 'variadic_parameter', 'property_promotion_parameter'],
    annotation: ['attribute_list', 'attribute_group', 'attribute'],
    closure: ['anonymous_function', 'arrow_function'],
    call: [
      'function_call_expression',
      'member_call_expression',
      'nullsafe_member_call_expression',
      'scoped_call_expression',
    ],
    construct: ['object_creation_expression'],
    member: [
      'member_access_expression',
      'nullsafe_member_access_expression',
      'scoped_property_access_expression',
      'class_constant_access_expression',
    ],
    argumentList: ['arguments'],
    identifier: ['name', 'variable_name', 'qualified_name', 'namespace_name'],
    string: ['string', 'encapsed_string', 'heredoc', 'nowdoc'],
    number: ['integer', 'float'],
    bool: ['boolean'],
    null: ['null'],
    branch: ['if_statement', 'conditional_expression'],
    alternative: ['else_if_clause', 'else_clause'],
    switch: ['switch_statement', 'match_expression'],
    switchCase: [
      'case_statement',
      'default_statement',
      'match_conditional_expression',
      'match_default_expression',
    ],
    loop: ['for_statement', 'foreach_statement', 'while_statement', 'do_statement'],
    return: ['return_statement'],
    throw: ['throw_expression'],
    exit: ['exit_statement'],
    try: ['try_statement'],
    handler: ['catch_clause'],
    finalizer: ['finally_clause'],
    block: ['compound_statement', 'colon_block', 'declaration_list', 'switch_block', 'match_block'],
    modifier: [
      'visibility_modifier',
      'static_modifier',
      'abstract_modifier',
      'final_modifier',
      'readonly_modifier',
    ],
    base: ['base_clause', 'class_interface_clause'],
  },
  /** Grammar kinds that fix an IR `TypeForm`. */
  typeForm: {
    class: ['class_declaration'],
    struct: [],
    interface: ['interface_declaration'],
    enum: ['enum_declaration'],
    record: [],
    trait: ['trait_declaration'],
    module: [],
  },
  fields: {
    name: ['name'],
    body: ['body'],
    parameters: ['parameters'],
    receiver: [],
    returnType: ['return_type'],
    type: ['type'],
    callee: ['function', 'name'],
    callReceiver: ['object', 'scope'],
    arguments: ['arguments'],
    memberObject: ['object', 'scope'],
    memberProperty: ['name'],
    condition: ['condition'],
    subject: ['condition'],
    consequence: ['body'],
    alternative: ['alternative'],
    target: ['left'],
    value: ['right', 'value', 'default_value'],
    superclass: [],
    decorated: [],
    importSource: [],
    importAlias: ['alias'],
    annotationName: [],
    annotationArguments: ['parameters'],
    tag: [],
  },
  /** Visibility is spelled by keyword tokens inside a `visibility_modifier` node. */
  visibility: { kind: 'modifier_tokens', tokens: ['public', 'protected', 'private'] },
} as const

/** How one `switch`-category grammar kind dispatches to its arms (read by the if-chain lowering in `../lower.ts`). */
export interface SwitchDispatchForm {
  readonly grammarKind: string
  /** IR binary operator comparing the subject with one arm label, as the language spells it. */
  readonly compare: string
  /** C-style arms: control falls into the next arm unless the arm ends in a `breakKinds` / exiting statement. */
  readonly fallthrough: boolean
  /** No arm matched and there is no default arm: the construct itself throws. */
  readonly unmatchedThrows: boolean
}

/** Arm-level grammar facts of the language's `switch` category (field names / node kinds of the pinned grammar). */
export interface SwitchDispatch {
  readonly forms: readonly SwitchDispatchForm[]
  /** Arm fields holding the label expressions (a grouping-only list node contributes each item). */
  readonly labelFields: readonly string[]
  /** Arm fields holding an expression-arm result (`match` arms); statement arms carry plain statement children. */
  readonly resultFields: readonly string[]
  readonly defaultArms: readonly string[]
  readonly breakKinds: readonly string[]
}

/**
 * PHP `switch` compares loosely (`==`) and falls through until `break`; PHP 8 `match` compares strictly (`===`), never
 * falls through, and throws `UnhandledMatchError` when no arm matches.
 */
export const PHP_SWITCH_DISPATCH: SwitchDispatch = {
  forms: [
    { grammarKind: 'switch_statement', compare: '==', fallthrough: true, unmatchedThrows: false },
    { grammarKind: 'match_expression', compare: '===', fallthrough: false, unmatchedThrows: true },
  ],
  labelFields: ['value', 'conditional_expressions'],
  resultFields: ['return_expression'],
  defaultArms: ['default_statement', 'match_default_expression'],
  breakKinds: ['break_statement'],
}

/**
 * Statement kinds the PHP lowering keeps `Opaque`, by control effect (grammar node kinds, pinned by
 * `tests/polyglot-specs-grammar-validity.test.ts`): `inert` kinds never transfer control (folded includes, inline HTML
 * between `?>` and `<?php`); `loopLeave` kinds leave the enclosing loop (`break` outside a lowered `switch`, `continue`).
 */
export const PHP_OPAQUE_CONTROL: {
  readonly inert: readonly string[]
  readonly loopLeave: readonly string[]
} = {
  inert: [...PHP_SYNTAX_SPEC.kinds.import, 'text_interpolation'],
  loopLeave: [...PHP_SWITCH_DISPATCH.breakKinds, 'continue_statement'],
}

/**
 * Script-terminating language constructs the grammar reads as plain names / calls: `die` always, `exit` in expression
 * position (`$ok or exit;`; a statement `exit` parses as `exit_statement`). Construct names are case-insensitive.
 */
export function isPhpExitConstruct(name: string): boolean {
  const construct = name.toLowerCase()
  return construct === 'die' || construct === 'exit'
}

/** What a PHP predefined superglobal holds. */
export type PhpSuperglobalState =
  /** Name-addressed request parameters: query string, form body, or both merged. */
  | 'request_parameter'
  /** Other client-supplied request state: cookies, uploads, server / request-header variables. */
  | 'request_metadata'
  /** The server-side session store. */
  | 'session'
  /** Process environment and the global symbol table. */
  | 'process'

/** The closed set of PHP's predefined superglobals (PHP manual, "Superglobals"), each by the state it holds. */
const PHP_SUPERGLOBALS = new Map<string, PhpSuperglobalState>([
  ['$_GET', 'request_parameter'],
  ['$_POST', 'request_parameter'],
  ['$_REQUEST', 'request_parameter'],
  ['$_COOKIE', 'request_metadata'],
  ['$_FILES', 'request_metadata'],
  ['$_SERVER', 'request_metadata'],
  ['$_SESSION', 'session'],
  ['$_ENV', 'process'],
  ['$GLOBALS', 'process'],
])

/** The state a `$`-spelled variable name reads when it is a PHP superglobal, else `null` (an ordinary variable). */
export const phpSuperglobalState = (name: string): PhpSuperglobalState | null =>
  PHP_SUPERGLOBALS.get(name) ?? null

/** Directory of the including file in a folded include path (PHP's `__DIR__`, equal to `dirname(__FILE__)`). */
export const PHP_INCLUDE_DIR = '__DIR__'

/**
 * Static path of a `require` / `include` (`_once`) operand: string literals joined by `.`, with `__DIR__`,
 * `dirname(__FILE__)` and `dirname(__DIR__)` folded onto {@link PHP_INCLUDE_DIR}; `null` when any part is dynamic.
 * Magic constants and function names are case-insensitive in PHP.
 */
export function phpIncludePath(e: Expr): string | null {
  switch (e.kind) {
    case 'string':
      return e.value
    case 'binary': {
      if (e.op !== '.') return null
      const [left, right] = [phpIncludePath(e.left), phpIncludePath(e.right)]
      return left === null || right === null ? null : `${left}${right}`
    }
    case 'ident':
      return e.name.toUpperCase() === PHP_INCLUDE_DIR ? PHP_INCLUDE_DIR : null
    case 'call': {
      const [only, ...more] = e.args
      const fn = e.callee.kind === 'ident' ? e.callee.name.replace(/^\\/, '').toLowerCase() : null
      if (fn !== 'dirname' || only === undefined || more.length > 0 || only.value.kind !== 'ident')
        return null
      const of = only.value.name.toUpperCase()
      if (of === '__FILE__') return PHP_INCLUDE_DIR
      return of === PHP_INCLUDE_DIR ? `${PHP_INCLUDE_DIR}/..` : null
    }
    default:
      return null
  }
}

/** Open tag prepended to a tag-less fragment so the grammar parses it as code instead of inline `text`. */
export const PHP_FRAGMENT_OPEN_TAG = '<?php '

/** Text handed to the PHP grammar plus how its positions map back to the source the caller indexed. */
export type PhpParseSource =
  | { readonly kind: 'tagged'; readonly text: string }
  | {
      readonly kind: 'fragment'
      readonly text: string
      /** Added to every parsed UTF-16 offset to land on the caller's source offset. */
      readonly offsetShift: number
      /** Added to parsed columns on row 0 only (the prefix never contains a newline). */
      readonly row0ColumnShift: number
    }

/** A parser position: UTF-16 offset plus 0-based row / UTF-16 column (tree-sitter `startIndex` + `startPosition`). */
export interface PhpParsePoint {
  readonly index: number
  readonly row: number
  readonly column: number
}

/**
 * Residual Heuristic (Debt): the PHP grammar treats everything before the first `<?php` / `<?=` tag as inline HTML
 * `text`, so a tag-less fragment (an extracted class body, a code snippet) would lower to zero structure. A source
 * holding no `<?` at all is therefore parsed with `'<?php '` prepended; positions on row 0 shift by `-6` columns and
 * every offset by `-6`. Retire this once callers carry the file's declared PHP mode instead of guessing from text.
 */
export function phpParseSource(src: string): PhpParseSource {
  if (src.includes('<?')) return { kind: 'tagged', text: src }
  const shift = -PHP_FRAGMENT_OPEN_TAG.length
  return {
    kind: 'fragment',
    text: `${PHP_FRAGMENT_OPEN_TAG}${src}`,
    offsetShift: shift,
    row0ColumnShift: shift,
  }
}

/** Maps a parser position of `phpParseSource(src).text` back onto `src`. */
export function phpSourcePoint(source: PhpParseSource, point: PhpParsePoint): PhpParsePoint {
  switch (source.kind) {
    case 'tagged':
      return point
    case 'fragment':
      return {
        index: point.index + source.offsetShift,
        row: point.row,
        column: point.row === 0 ? point.column + source.row0ColumnShift : point.column,
      }
    default:
      return assertNeverSource(source)
  }
}

function assertNeverSource(value: never): never {
  throw new Error(`unhandled PHP parse source: ${JSON.stringify(value)}`)
}
