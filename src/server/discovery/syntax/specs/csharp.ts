/**
 * C# grammar spec (C61 Wave 1a): the `tree-sitter-c-sharp` node-kind and field names the polyglot lowering reads,
 * grouped by the syntactic category they lower to in `../polyglot-ir.ts`. Pure grammar data: every string below is a
 * node kind, field name, or keyword token of the pinned `@vscode/tree-sitter-wasm` grammar (pinned by
 * `tests/polyglot-specs-grammar-validity.test.ts`); no framework, library, or authorization vocabulary.
 *
 * A `constructor_initializer` has no callee field: its callee is the `base` / `this` keyword before the argument list.
 * Call-form exits (`Environment.Exit`) are ordinary `invocation_expression`s; the grammar has no exit statement.
 */
import type { SyntaxLang } from '../polyglot-ir.ts'

export const CSHARP_SYNTAX_SPEC = {
  lang: 'csharp' satisfies SyntaxLang,
  grammar: 'c-sharp',
  root: 'compilation_unit',
  kinds: {
    comment: ['comment'],
    namespace: ['namespace_declaration', 'file_scoped_namespace_declaration'],
    import: ['using_directive', 'extern_alias_directive'],
    constant: ['enum_member_declaration'],
    function: [
      'method_declaration',
      'constructor_declaration',
      'destructor_declaration',
      'operator_declaration',
      'conversion_operator_declaration',
      'local_function_statement',
      'accessor_declaration',
    ],
    typeDeclaration: [
      'class_declaration',
      'struct_declaration',
      'interface_declaration',
      'enum_declaration',
      'record_declaration',
      'delegate_declaration',
    ],
    variable: [
      'field_declaration',
      'property_declaration',
      'event_field_declaration',
      'local_declaration_statement',
      'variable_declarator',
    ],
    parameter: ['parameter', 'implicit_parameter'],
    annotation: ['attribute_list', 'attribute'],
    closure: ['lambda_expression', 'anonymous_method_expression'],
    // `: base(...)` / `: this(...)` constructor initializers lower as a leading call of the constructor body.
    call: ['invocation_expression', 'constructor_initializer'],
    construct: [
      'object_creation_expression',
      'implicit_object_creation_expression',
      'anonymous_object_creation_expression',
    ],
    member: [
      'member_access_expression',
      'conditional_access_expression',
      'member_binding_expression',
    ],
    argumentList: ['argument_list', 'attribute_argument_list', 'bracketed_argument_list'],
    identifier: ['identifier', 'qualified_name', 'generic_name', 'alias_qualified_name'],
    string: [
      'string_literal',
      'verbatim_string_literal',
      'raw_string_literal',
      'interpolated_string_expression',
      'character_literal',
    ],
    number: ['integer_literal', 'real_literal'],
    bool: ['boolean_literal'],
    null: ['null_literal'],
    branch: ['if_statement', 'conditional_expression'],
    alternative: [],
    switch: ['switch_statement', 'switch_expression'],
    switchCase: ['switch_section', 'switch_expression_arm'],
    loop: ['for_statement', 'foreach_statement', 'while_statement', 'do_statement'],
    return: ['return_statement', 'yield_statement'],
    throw: ['throw_statement', 'throw_expression'],
    exit: [],
    try: ['try_statement', 'using_statement'],
    handler: ['catch_clause'],
    finalizer: ['finally_clause'],
    block: ['block', 'declaration_list', 'switch_body', 'arrow_expression_clause'],
    modifier: ['modifier'],
    base: ['base_list'],
  },
  /** Grammar kinds that fix an IR `TypeForm`. */
  typeForm: {
    class: ['class_declaration'],
    struct: ['struct_declaration'],
    interface: ['interface_declaration'],
    enum: ['enum_declaration'],
    record: ['record_declaration'],
    trait: [],
    module: [],
  },
  fields: {
    name: ['name'],
    body: ['body'],
    parameters: ['parameters'],
    receiver: [],
    returnType: ['returns', 'type'],
    type: ['type'],
    callee: ['function'],
    callReceiver: [],
    arguments: ['arguments'],
    memberObject: ['expression', 'condition'],
    memberProperty: ['name'],
    condition: ['condition'],
    subject: ['value'],
    consequence: ['consequence'],
    alternative: ['alternative'],
    target: ['left'],
    value: ['right', 'value'],
    superclass: [],
    decorated: [],
    importSource: [],
    importAlias: ['name'],
    annotationName: ['name'],
    annotationArguments: [],
    tag: [],
  },
  /** Visibility is spelled by keyword tokens inside `modifier` nodes. */
  visibility: {
    kind: 'modifier_tokens',
    tokens: ['public', 'protected', 'internal', 'private', 'file'],
  },
} as const
