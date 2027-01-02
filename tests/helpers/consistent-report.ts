/** SYNTHETIC: the `report_span_check` arguments of a model that finds every claim consistent and answers what it was asked. */
import { numberedLinesOf } from '../../src/server/verify/policy-corroboration/fact-check-tools.ts'
import {
  DISCLOSED_DATA_QUOTE_KEY,
  READ_IMPACT_QUESTION,
} from '../../src/server/verify/policy-corroboration/read-impact.ts'
import { quotesMoreThanOneWord } from '../../src/server/verify/policy-corroboration/span-claim-quotes.ts'

/** `message`: the check's own user message. A read is asked for the data it disclosed, copied here from the first cited line. */
export function consistentReportOn(message: string): Record<string, unknown> {
  const report = { contradictions: [], verdict: 'consistent' }
  if (!message.includes(READ_IMPACT_QUESTION)) return report
  const cited = message.slice(message.indexOf('\nCITED SPANS\n')).split('\n')
  const numbered = cited.flatMap(line => {
    const at = line.indexOf('| ')
    const text = line.slice(at + 2)
    return at > 0 && numberedLinesOf(text, Number(line.slice(0, at)))[0] === line ? [text] : []
  })
  const quote = numbered.find(quotesMoreThanOneWord)
  return quote === undefined ? report : { ...report, [DISCLOSED_DATA_QUOTE_KEY]: quote }
}
