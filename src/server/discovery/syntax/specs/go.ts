/**
 * Go grammar spec (C61 Wave 1a): the `tree-sitter-go` node-kind and field names the polyglot lowering reads, grouped
 * by the syntactic category they lower to in `../polyglot-ir.ts`. Pure grammar data: every string below is a node
 * kind or field name of the pinned `@vscode/tree-sitter-wasm` grammar (pinned by
 * `tests/polyglot-specs-grammar-validity.test.ts`); no framework, library, or authorization vocabulary.
 *
 * Call-form exits (`panic`, `os.Exit`) are ordinary `call_expression`s; the grammar has no exit statement.
 */
import type { SyntaxLang } from '../polyglot-ir.ts'

export const GO_SYNTAX_SPEC = {
  lang: 'go' satisfies SyntaxLang,
  grammar: 'go',
  root: 'source_file',
  kinds: {
    comment: ['comment'],
    namespace: ['package_clause'],
    import: ['import_declaration', 'import_spec'],
    constant: ['const_declaration', 'const_spec'],
    function: ['function_declaration', 'method_declaration', 'method_elem'],
    typeDeclaration: ['type_spec', 'type_alias'],
    variable: ['var_declaration', 'var_spec', 'field_declaration', 'short_var_declaration'],
    parameter: ['parameter_declaration', 'variadic_parameter_declaration'],
    annotation: [],
    closure: ['func_literal'],
    call: ['call_expression'],
    construct: ['composite_literal'],
    member: ['selector_expression'],
    argumentList: ['argument_list'],
    identifier: ['identifier', 'field_identifier', 'type_identifier', 'package_identifier'],
    string: ['interpreted_string_literal', 'raw_string_literal', 'rune_literal'],
    number: ['int_literal', 'float_literal', 'imaginary_literal'],
    bool: ['true', 'false'],
    null: ['nil'],
    branch: ['if_statement'],
    alternative: [],
    switch: ['expression_switch_statement', 'type_switch_statement', 'select_statement'],
    switchCase: ['expression_case', 'type_case', 'communication_case', 'default_case'],
    loop: ['for_statement'],
    return: ['return_statement'],
    throw: [],
    exit: [],
    try: [],
    handler: [],
    finalizer: ['defer_statement'],
    block: ['block', 'statement_list'],
    modifier: [],
    base: [],
  },
  /** Grammar kinds that fix an IR `TypeForm`: Go spells the form on the `type` child of a `type_spec`. */
  typeForm: {
    class: [],
    struct: ['struct_type'],
    interface: ['interface_type'],
    enum: [],
    record: [],
    trait: [],
    module: [],
  },
  fields: {
    name: ['name'],
    body: ['body'],
    parameters: ['parameters'],
    receiver: ['receiver'],
    returnType: ['result'],
    type: ['type'],
    callee: ['function'],
    callReceiver: [],
    arguments: ['arguments'],
    memberObject: ['operand'],
    memberProperty: ['field'],
    condition: ['condition'],
    subject: ['value'],
    consequence: ['consequence'],
    alternative: ['alternative'],
    target: ['left', 'name'],
    value: ['right', 'value'],
    superclass: [],
    decorated: [],
    importSource: ['path'],
    importAlias: ['name'],
    annotationName: [],
    annotationArguments: [],
    tag: ['tag'],
  },
  /** Language rule (Go spec "Exported identifiers"): an upper-case initial letter exports; there are no tokens. */
  visibility: { kind: 'identifier_case' },
} as const
