/**
 * `page.getByRole('button', { disabled: false })` for a sign-in page fake whose locators each already answer for one
 * element: the driver intersects a submit selector with it (`locator.and`, `chooseSubmitControl`) and a fake's `and`
 * keeps its own locator, so this one is never read and matches nothing itself.
 */
import type { PlaywrightFormLocator } from '../../src/server/boundary/auth/persona-auth-types.ts'

export function fakeRoleButtons(): PlaywrightFormLocator {
  const unread = async (): Promise<never> => {
    throw new Error('fake getByRole locator is only an and() operand')
  }
  const locator: PlaywrightFormLocator = {
    count: async () => 0,
    first: () => locator,
    and: () => locator,
    filter: () => locator,
    waitFor: unread,
    fill: unread,
    click: unread,
    press: unread,
  }
  return locator
}
