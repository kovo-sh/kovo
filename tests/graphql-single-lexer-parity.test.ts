import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { GRAPHQL_DOCUMENT_PARSE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { parseGraphqlExecutableDocument } from '../src/server/core/graphql/lexer.ts'
import { isWireConfirmedGraphqlResponse } from '../src/server/core/graphql/wire-confirmation.ts'
import type { GraphqlDocumentParseResult } from '../src/server/core/graphql/lexer.ts'

type Parsed = Extract<GraphqlDocumentParseResult, { ok: true }>

function parsedOk(source: string, operationName: string | null = null): Parsed {
  const result = parseGraphqlExecutableDocument(source, operationName)
  assert.equal(
    result.ok,
    true,
    `expected ok parse for ${JSON.stringify(source)}: ${JSON.stringify(result)}`,
  )
  return result as Parsed
}

function failure(source: string, operationName: string | null = null) {
  const result = parseGraphqlExecutableDocument(source, operationName)
  assert.equal(result.ok, false, `expected failed parse for ${JSON.stringify(source)}`)
  return result as Extract<GraphqlDocumentParseResult, { ok: false }>
}

describe('graphql single lexer: top-level tokens', () => {
  it('rejects unknown top-level names instead of skipping them', () => {
    assert.deepEqual(failure('reset { cache }'), {
      ok: false,
      reason: 'unexpected_top_level_token',
      truncated: false,
    })
    assert.equal(failure('{ a } reset { cache }').reason, 'unexpected_top_level_token')
    assert.equal(failure('type Query { a: Int }').reason, 'unexpected_top_level_token')
  })

  it('rejects malformed lexemes and grammar fail-closed', () => {
    assert.equal(failure('{ a(x: "\\q") }').reason, 'invalid_string_escape')
    assert.equal(failure('{ a(x: "\\uD800") }').reason, 'invalid_string_escape')
    assert.equal(failure('{ a(x: "\\u{110000}") }').reason, 'invalid_string_escape')
    assert.equal(failure('{ a(x: "abc) }').reason, 'unterminated_string')
    assert.equal(failure('{ a(x: """abc) }').reason, 'unterminated_block_string')
    assert.equal(failure('{ a(x: 01) }').reason, 'invalid_number')
    assert.equal(failure('{ a(x: 1.5e) }').reason, 'invalid_number')
    assert.equal(failure('{ a(x: 12abc) }').reason, 'invalid_number')
    assert.equal(failure('{ a ? }').reason, 'invalid_character')
    assert.equal(failure('{ a(x: "\uD800") }').reason, 'invalid_string_character')
    assert.equal(failure('{ a(x: """\uDC00""") }').reason, 'invalid_string_character')
    assert.equal(failure('{ a { b }').reason, 'unexpected_end')
    assert.equal(failure('{ }').reason, 'unexpected_token')
    assert.equal(failure('query Q(x: Int) { a }').reason, 'unexpected_token')
    assert.equal(failure('# only a comment').reason, 'empty_document')
  })

  it('enforces spec structural rules', () => {
    assert.equal(failure('fragment F on T { a }').reason, 'no_operation')
    assert.equal(failure('{ a } query B { b }').reason, 'anonymous_operation_not_alone')
    assert.equal(failure('query A { a } query A { b }').reason, 'duplicate_operation_name')
    assert.equal(
      failure('{ ...F } fragment F on T { a } fragment F on T { b }').reason,
      'duplicate_fragment_name',
    )
    assert.equal(failure('{ ...Missing }').reason, 'unknown_fragment')
    assert.equal(
      failure('{ ...A } fragment A on T { ...B } fragment B on T { x { ...A } }').reason,
      'fragment_cycle',
    )
    assert.equal(failure('{ ...on } ').reason, 'unexpected_token')
  })
})

describe('graphql single lexer: operation selection', () => {
  it('two named operations without operationName are always ambiguous', () => {
    const doc = parsedOk('query A { me { id } } query B { you { id } }')
    assert.deepEqual(doc.selected, { kind: 'ambiguous', cause: 'multiple_operations_without_name' })
    assert.equal(doc.anyMutation, false)
    const unmatched = parsedOk('query A { me { id } } query B { you { id } }', 'C')
    assert.deepEqual(unmatched.selected, { kind: 'ambiguous', cause: 'operation_name_not_found' })
    const anonymousNamed = parsedOk('{ me { id } }', 'A')
    assert.equal(anonymousNamed.selected.kind, 'ambiguous')
  })

  it('selects the named query while anyMutation still sees the sibling mutation', () => {
    const doc = parsedOk('query A{me{id}} mutation B{wipe}', 'A')
    assert.deepEqual(doc.selected, { kind: 'query', index: 0 })
    assert.equal(doc.anyMutation, true)
    assert.deepEqual(
      doc.operations.map(op => [op.type, op.name]),
      [
        ['query', 'A'],
        ['mutation', 'B'],
      ],
    )
    assert.deepEqual(parsedOk('query A{me{id}} mutation B{wipe}', 'B').selected, {
      kind: 'mutation',
      index: 1,
    })
  })

  it('treats mutation keywords inside block strings, strings and comments as inert', () => {
    const doc = parsedOk(
      'query Q {\n  # mutation { wipe }\n  search(text: """mutation""", other: "mutation { x }") { id }\n}',
    )
    assert.deepEqual(doc.selected, { kind: 'query', index: 0 })
    assert.equal(doc.anyMutation, false)
    assert.deepEqual(doc.operations[0]?.rootSelections, [
      { field: 'search', responseKey: 'search' },
    ])
  })

  it('parses valid aliases as ordinary query fields', () => {
    const doc = parsedOk('{ a: viewer { id } b: viewer { name } }')
    assert.deepEqual(doc.selected, { kind: 'query', index: 0 })
    assert.equal(doc.anyMutation, false)
    assert.deepEqual(doc.operations[0]?.rootSelections, [
      { field: 'viewer', responseKey: 'a' },
      { field: 'viewer', responseKey: 'b' },
    ])
  })

  it('flattens inline fragments and resolves root fragment spreads', () => {
    const doc = parsedOk(
      'mutation M($id: ID! = "x") @trace { ...Root ... on Mutation { del(id: $id) } __typename }\n' +
        'fragment Root on Mutation { create(input: { name: "n" }) { id } }',
    )
    assert.equal(doc.selected.kind, 'mutation')
    assert.deepEqual(
      doc.operations[0]?.rootSelections.map(sel => sel.field),
      ['create', 'del', '__typename'],
    )
  })
})

describe('graphql single lexer: literal spans', () => {
  it('round-trips every inline argument literal by byte span', () => {
    const source =
      'query Q($v: Int = 5) {\n  item(id: "a\\u00e9\\"b", n: -12.5e2, ok: true, nil: null, big: 9007199254740993,\n' +
      '    input: { tags: ["x", """\n      block\n        text\n    """], v: $v, e: ENUM }) @skip(if: false) { id }\n}'
    const doc = parsedOk(source)
    const spans = doc.literalSpans
    assert.deepEqual(
      spans.map(span => [span.keyPath.join('.'), span.valueKind, span.value]),
      [
        ['id', 'string', 'aé"b'],
        ['n', 'number', -1250],
        ['ok', 'boolean', true],
        ['nil', 'null', null],
        ['big', 'number', '9007199254740993'],
        ['input.tags.0', 'string', 'x'],
        ['input.tags.1', 'string', 'block\n  text'],
        ['if', 'boolean', false],
      ],
    )
    for (const span of spans) {
      const lexeme = source.slice(span.start, span.end)
      if (span.valueKind === 'string')
        assert.equal(lexeme.startsWith('"') && lexeme.endsWith('"'), true, lexeme)
      else
        assert.equal(
          lexeme,
          span.valueKind === 'null'
            ? 'null'
            : String(span.value === -1250 ? '-12.5e2' : span.value),
        )
    }
    // Splicing a span keeps the rest of the document byte-identical and still parseable.
    const first = spans[0]!
    const patched = `${source.slice(0, first.start)}"z"${source.slice(first.end)}`
    const reparsed = parsedOk(patched)
    assert.equal(reparsed.literalSpans[0]?.value, 'z')
    assert.equal(patched.slice(0, first.start), source.slice(0, first.start))
  })

  it('decodes surrogate pairs and braced escapes, keeping offsets in UTF-16 units', () => {
    const source = '{ a(x: "\\uD83D\\uDE00\\u{1F600}😀", y: 1) }'
    const doc = parsedOk(source)
    assert.equal(doc.literalSpans[0]?.value, '😀😀😀')
    const y = doc.literalSpans[1]!
    assert.equal(source.slice(y.start, y.end), '1')
  })

  it('accepts raw C0 controls inside strings (SourceCharacter = any Unicode scalar value)', () => {
    // A server executes these documents; rejecting them would decode distinct operations as one REST opId.
    const doc = parsedOk(
      'query GetRecord { getRecord(note: "a\u0001b", memo: """c\u001fd""") { id } }',
    )
    assert.deepEqual(
      doc.literalSpans.map(span => span.value),
      ['a\u0001b', 'c\u001fd'],
    )
    assert.equal(doc.selected.kind, 'query')
  })
})

describe('graphql single lexer: budgets fail closed', () => {
  it('flags oversized, over-tokened and over-nested documents as truncated', () => {
    const big = `{ a(x: "${'a'.repeat(GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxDocumentChars)}") }`
    assert.deepEqual(failure(big), { ok: false, reason: 'document_too_large', truncated: true })
    const manyTokens = `{ ${'a '.repeat(GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxTokens)}}`
    assert.deepEqual(failure(manyTokens), {
      ok: false,
      reason: 'token_budget_exceeded',
      truncated: true,
    })
    const levels = GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxNestingDepth + 1
    const deep = `${'{ a '.repeat(levels)}${'}'.repeat(levels)}`
    assert.deepEqual(failure(deep), {
      ok: false,
      reason: 'nesting_budget_exceeded',
      truncated: true,
    })
  })

  it('bounds exponential fragment expansion', () => {
    const fragments = Array.from(
      { length: 20 },
      (_, k) => `fragment F${k} on T { ...F${k + 1} ...F${k + 1} }`,
    )
    const source = `{ ...F0 } ${fragments.join(' ')} fragment F20 on T { leaf }`
    assert.deepEqual(failure(source), {
      ok: false,
      reason: 'fragment_expansion_budget_exceeded',
      truncated: true,
    })
  })
})

describe('isWireConfirmedGraphqlResponse', () => {
  it('confirms spec response envelopes on JSON media types', () => {
    assert.equal(
      isWireConfirmedGraphqlResponse(
        'application/graphql-response+json; charset=utf-8',
        '{"data":{"me":{"id":"1"}}}',
      ),
      true,
    )
    assert.equal(
      isWireConfirmedGraphqlResponse(
        'application/json',
        '{"errors":[{"message":"denied","path":["me",0],"locations":[{"line":1,"column":3}]}],"data":null}',
      ),
      true,
    )
    assert.equal(
      isWireConfirmedGraphqlResponse(
        'Application/JSON',
        '[{"data":{"a":1}},{"data":{"b":2},"extensions":{}}]',
      ),
      true,
    )
  })

  it('rejects non-GraphQL media types and non-envelope bodies', () => {
    assert.equal(isWireConfirmedGraphqlResponse('text/html', '{"data":{"me":{"id":"1"}}}'), false)
    assert.equal(isWireConfirmedGraphqlResponse('application/json', '{"data":[{"id":1}]}'), false)
    assert.equal(
      isWireConfirmedGraphqlResponse('application/json', '{"data":{"id":1},"meta":{}}'),
      false,
    )
    assert.equal(isWireConfirmedGraphqlResponse('application/json', '{"data":null}'), false)
    assert.equal(isWireConfirmedGraphqlResponse('application/json', '{"errors":[]}'), false)
    assert.equal(isWireConfirmedGraphqlResponse('application/json', '{"errors":["denied"]}'), false)
    assert.equal(
      isWireConfirmedGraphqlResponse(
        'application/json',
        '{"errors":[{"message":"x","locations":[{"line":0}]}]}',
      ),
      false,
    )
    assert.equal(
      isWireConfirmedGraphqlResponse('application/graphql-response+json', 'not json'),
      false,
    )
    assert.equal(isWireConfirmedGraphqlResponse('application/json', '[]'), false)
    assert.equal(isWireConfirmedGraphqlResponse('', '{"data":{}}'), false)
  })
})
