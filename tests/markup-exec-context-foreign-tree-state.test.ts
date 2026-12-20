// @kernel
/**
 * R3-05 review of the integration-point CDATA fix: the markup scanner's foreign-content stack must never under-report
 * foreign state a browser keeps. Rejecting cases (each confirmed on the reviewed head): an `</svg>` / `</math>` the
 * browser ignores because an HTML child sits above the integration point (a later CDATA is real and hides the tag), a
 * non-script raw-text element in foreign content (data state: a comment hides the tag), `annotation-xml` without an HTML
 * `encoding` (a MathML `<script>` never runs) and `mglyph` under `mi` (MathML, so its `<script>` never runs).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { hasNonceInExecutableMarkupContext } from '../src/server/oracle-invariants.ts'

const N = 'kovoNonceForeignTree01'
const tag = `<img src=x onerror=${N}()>`
const script = `<script>${N}()</script>`

describe('foreign tree state the scanner cannot track fails closed', () => {
  const inert = [
    `<svg><foreignObject><div></svg></div><![CDATA[ a > ${tag} ]]></foreignObject>`,
    `<svg><foreignObject><b></svg></b><![CDATA[ a > ${tag} ]]>`,
    `<math><mi><div></math></div><![CDATA[ a > ${tag} ]]>`,
    `<svg><foreignObject><div></svg></div></foreignObject><script>&#39;${N}()&#39;</script>`,
    `<svg><style><!--</style>${tag}--></style></svg>`,
    `<svg><title><!--</title>${tag}--></title></svg>`,
    `<math><textarea><!--</textarea>${tag}--></textarea></math>`,
    `<svg><style><![CDATA[</style>${tag}]]></style></svg>`,
    `<math><annotation-xml>${script}</annotation-xml></math>`,
    `<math><annotation-xml encoding="image/svg+xml">${script}</annotation-xml></math>`,
    `<math><mi><mglyph>${script}</mglyph></mi></math>`,
    `<math><mo><malignmark>${script}</malignmark></mo></math>`,
    `<math><mi><b></b><mglyph>${script}</mglyph></mi></math>`,
  ]
  for (const body of inert)
    test(`rejects ${body.slice(0, 56)}`, () =>
      assert.equal(hasNonceInExecutableMarkupContext(body, N), false))
})

describe('clean twins still confirm', () => {
  const live = [
    `<svg><foreignObject><div></div>${tag}</foreignObject></svg>`,
    `<svg></svg><![CDATA[ a > ${tag} ]]>`,
    `<svg><foreignObject></svg><![CDATA[ a ]]>${tag}`,
    `<math><mi></math><![CDATA[ a > ${tag} ]]>`,
    `<svg><foreignObject><svg></svg></foreignObject></svg><![CDATA[ a > ${tag} ]]>`,
    `<svg><style>.a{}</style>${tag}</svg>`,
    `<svg><foreignObject><style><!--</style>${tag}--></style></foreignObject></svg>`,
    `<math><annotation-xml encoding="text/html">${script}</annotation-xml></math>`,
    `<math><annotation-xml encoding="Application/XHTML+XML">${script}</annotation-xml></math>`,
    `<math><mi>${script}</mi></math>`,
    `<math><mi><mglyph></mglyph>${script}</mi></math>`,
    `<svg><foreignObject><p>x</p>${script}</foreignObject></svg>`,
  ]
  for (const body of live)
    test(`confirms ${body.slice(0, 56)}`, () =>
      assert.equal(hasNonceInExecutableMarkupContext(body, N), true))
})
