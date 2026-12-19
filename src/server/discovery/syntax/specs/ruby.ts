/**
 * Ruby grammar spec (C61 Wave 1a): the `tree-sitter-ruby` node-kind and field names the polyglot lowering reads,
 * grouped by the syntactic category they lower to in `../polyglot-ir.ts`. Pure grammar data: every string below is a
 * node kind or field name of the pinned `@vscode/tree-sitter-wasm` grammar (pinned by
 * `tests/polyglot-specs-grammar-validity.test.ts`); no framework, library, or authorization vocabulary.
 *
 * Ruby spells imports, visibility sections, exits and raises as ordinary method `call`s (`require`, `private`,
 * `exit`, `raise`): the grammar has no dedicated kinds for them, so those categories stay empty and the lowering
 * reads them as calls.
 */
import type { SyntaxLang } from '../polyglot-ir.ts'

export const RUBY_SYNTAX_SPEC = {
  lang: 'ruby' satisfies SyntaxLang,
  grammar: 'ruby',
  root: 'program',
  kinds: {
    comment: ['comment'],
    namespace: ['module'],
    import: [],
    constant: ['constant'],
    function: ['method', 'singleton_method'],
    typeDeclaration: ['class', 'module', 'singleton_class'],
    variable: ['assignment', 'operator_assignment'],
    parameter: [
      'optional_parameter',
      'splat_parameter',
      'hash_splat_parameter',
      'keyword_parameter',
      'block_parameter',
      'destructured_parameter',
    ],
    annotation: [],
    closure: ['lambda', 'block', 'do_block'],
    call: ['call'],
    construct: [],
    member: ['call', 'scope_resolution'],
    // `%i[a b]` / `%w[a b]` literals carry only their items between delimiters: they lower as lists.
    argumentList: ['argument_list', 'symbol_array', 'string_array'],
    identifier: [
      'identifier',
      'constant',
      'instance_variable',
      'class_variable',
      'global_variable',
    ],
    // `hash_key_symbol` is the `key` of a `key: value` pair: a literal name, never a variable read.
    string: [
      'string',
      'chained_string',
      'heredoc_body',
      'simple_symbol',
      'delimited_symbol',
      'bare_symbol',
      'bare_string',
      'hash_key_symbol',
    ],
    number: ['integer', 'float', 'rational', 'complex'],
    bool: ['true', 'false'],
    null: ['nil'],
    branch: ['if', 'unless', 'if_modifier', 'unless_modifier', 'conditional'],
    alternative: ['elsif', 'else'],
    switch: ['case', 'case_match'],
    switchCase: ['when', 'in_clause'],
    loop: ['while', 'until', 'for', 'while_modifier', 'until_modifier'],
    return: ['return', 'next', 'break'],
    throw: [],
    exit: [],
    // A `method` / `do_block` `body_statement` holding `rescue` / `ensure` children is an implicit `begin`.
    try: ['begin'],
    handler: ['rescue', 'rescue_modifier'],
    finalizer: ['ensure'],
    block: ['body_statement', 'block_body', 'then', 'do'],
    modifier: [],
    base: ['superclass'],
  },
  /** Grammar kinds that fix an IR `TypeForm`. */
  typeForm: {
    class: ['class', 'singleton_class'],
    struct: [],
    interface: [],
    enum: [],
    record: [],
    trait: [],
    module: ['module'],
  },
  fields: {
    name: ['name'],
    body: ['body'],
    parameters: ['parameters'],
    receiver: ['object'],
    returnType: [],
    type: [],
    callee: ['method'],
    callReceiver: ['receiver'],
    arguments: ['arguments', 'block'],
    memberObject: ['receiver', 'scope'],
    memberProperty: ['method', 'name'],
    condition: ['condition'],
    subject: ['value'],
    consequence: ['consequence', 'body'],
    alternative: ['alternative'],
    target: ['left'],
    value: ['right', 'value'],
    superclass: ['superclass'],
    decorated: [],
    importSource: [],
    importAlias: [],
    annotationName: [],
    annotationArguments: [],
    tag: [],
  },
  /**
   * Visibility is a `private` / `protected` / `public` call on `Module`; no grammar tokens. A bare section call sets the
   * visibility of the later instance methods in the same body (a wrapper call with arguments leaves the section as is).
   */
  visibility: { kind: 'section_call', calls: ['public', 'protected', 'private'] },
} as const
