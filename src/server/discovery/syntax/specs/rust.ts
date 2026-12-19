/**
 * Rust grammar spec (C61): the `tree-sitter-rust` node-kind and field names the polyglot lowering reads, grouped by
 * the syntactic category they lower to in `../polyglot-ir.ts`. Pure grammar data: every string below is a node kind,
 * field name, or keyword token of the pinned `@vscode/tree-sitter-wasm` grammar (pinned by
 * `tests/polyglot-specs-grammar-validity.test.ts`); no framework, library, or authorization vocabulary.
 *
 * Language notes the categories encode:
 *   - `if` / `match` / loops are expressions; in statement position they sit in a grouping-only `expression_statement`,
 *     and a block's tail expression has no wrapper at all, so both lower as statements.
 *   - Patterns bind names, they never evaluate: the pattern kinds sit in `parameter`, so a `let` / `match` pattern
 *     lowers `Opaque` instead of as an expression it is not (`let (a, b)` tuples stay a list target).
 *   - An `impl` block carries a type's methods and spells no `name`: it lowers as a `class`-form type named by its
 *     `type` field; a `trait` is an interface (its bodiless `fn` items are signatures).
 *   - A macro's token tree is unparsed grammar input: a macro call lowers with its name and no arguments.
 *   - Outer attributes (`#[...]`) are siblings of the item they precede, not children: they lower `Opaque` in place.
 *   - Call-form exits (`panic!`, `std::process::exit`) are ordinary calls; Rust has no throw statement.
 *   - `expr?` (`try_expression`) lowers as a unary `?` over its operand (no category here): it exits only when the
 *     operand is an error, so readers decide (`Err(..)?` always propagates, see `policy-rust-guards.ts`).
 */
import type { SyntaxLang } from '../polyglot-ir.ts'
import type { SwitchDispatch } from './php.ts'

export const RUST_SYNTAX_SPEC = {
  lang: 'rust' satisfies SyntaxLang,
  grammar: 'rust',
  root: 'source_file',
  kinds: {
    comment: ['line_comment', 'block_comment'],
    namespace: [],
    import: ['use_declaration', 'use_as_clause', 'use_wildcard'],
    constant: ['const_item', 'static_item', 'enum_variant'],
    function: ['function_item', 'function_signature_item'],
    typeDeclaration: [
      'struct_item',
      'union_item',
      'enum_item',
      'trait_item',
      'impl_item',
      'mod_item',
    ],
    variable: ['let_declaration', 'field_declaration'],
    parameter: [
      'parameter',
      'self_parameter',
      'variadic_parameter',
      'match_pattern',
      'tuple_struct_pattern',
      'struct_pattern',
      'or_pattern',
      'slice_pattern',
      'captured_pattern',
      'ref_pattern',
      'mut_pattern',
      'reference_pattern',
    ],
    annotation: ['attribute_item', 'inner_attribute_item'],
    closure: ['closure_expression'],
    call: ['call_expression', 'macro_invocation'],
    construct: [],
    member: ['field_expression', 'scoped_identifier'],
    argumentList: ['arguments'],
    identifier: ['identifier', 'field_identifier', 'type_identifier', 'self', 'crate', 'super'],
    string: ['string_literal', 'raw_string_literal', 'char_literal'],
    number: ['integer_literal', 'float_literal'],
    bool: ['boolean_literal'],
    null: [],
    branch: ['if_expression'],
    alternative: ['else_clause'],
    switch: ['match_expression'],
    switchCase: ['match_arm'],
    loop: ['for_expression', 'while_expression', 'loop_expression'],
    return: ['return_expression'],
    throw: [],
    exit: [],
    try: [],
    handler: [],
    finalizer: [],
    block: [
      'block',
      'unsafe_block',
      'declaration_list',
      'field_declaration_list',
      'enum_variant_list',
    ],
    modifier: ['visibility_modifier', 'function_modifiers'],
    base: [],
  },
  /** Grammar kinds that fix an IR `TypeForm`. */
  typeForm: {
    class: ['impl_item'],
    struct: ['struct_item', 'union_item'],
    interface: ['trait_item'],
    enum: ['enum_item'],
    record: [],
    trait: [],
    module: ['mod_item'],
  },
  fields: {
    name: ['name'],
    body: ['body'],
    parameters: ['parameters'],
    receiver: [],
    returnType: ['return_type'],
    type: ['type'],
    callee: ['function', 'macro'],
    callReceiver: [],
    arguments: ['arguments'],
    memberObject: ['value', 'path'],
    memberProperty: ['field', 'name'],
    condition: ['condition'],
    subject: ['value'],
    consequence: ['consequence'],
    alternative: ['alternative'],
    target: ['pattern'],
    value: ['value'],
    superclass: ['bounds'],
    decorated: [],
    importSource: ['argument', 'path'],
    importAlias: ['alias'],
    annotationName: [],
    annotationArguments: [],
    tag: [],
  },
  /** Visibility is spelled by the `pub` keyword token inside a `visibility_modifier` node (items are private by default). */
  visibility: { kind: 'modifier_tokens', tokens: ['pub'] },
} as const

/**
 * Rust `match` lowers to an if-chain over its arms: never falls through, and is exhaustive (no unmatched throw). An arm
 * label is its pattern (kept `Opaque`, see the spec notes), so `compare` only joins the subject to that opaque label;
 * a wildcard `_` arm is an ordinary arm kind, so no arm is a grammar-level default.
 */
export const RUST_MATCH_DISPATCH: SwitchDispatch = {
  forms: [
    { grammarKind: 'match_expression', compare: '==', fallthrough: false, unmatchedThrows: false },
  ],
  labelFields: ['pattern'],
  resultFields: ['value'],
  defaultArms: [],
  breakKinds: [],
}
