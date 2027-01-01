/**
 * Which committed files never run in the deployed application, by the path alone: the test-runner conventions every source
 * walk skips, and the trees that hold fixtures, seeds, documentation or examples. It says nothing of what a file holds.
 */

/** A name as the markers below compare it: lower case, underscores and a plural `s` folded away. */
const stemOf = (name: string): string => {
  const n = name.toLowerCase().split('_').join('')
  return n.endsWith('s') ? n.slice(0, -1) : n
}

/**
 * Test-runner tree (`test/`, `tests/`, `spec/`, `specs/`, `__tests__/`): the directory form of the same `test` / `spec`
 * discovery markers {@link isTestFile} applies to file names (underscores and a plural `s` folded away).
 */
export const isTestTreeDir = (name: string): boolean => {
  const stem = stemOf(name)
  return stem === 'test' || stem === 'spec'
}
/**
 * Test-runner file names. The JUnit / PHPUnit `*Test` suffix is a PascalCase word, so it is matched case-sensitively:
 * `OrderTest.java` is a test, `Latest.java` and `Contest.php` are production source.
 */
export const isTestFile = (name: string): boolean => {
  const n = name.toLowerCase()
  return (
    n.includes('.test.') ||
    n.includes('.spec.') ||
    n.endsWith('_test.go') ||
    n.startsWith('test_') ||
    n.endsWith('_test.py') ||
    n.endsWith('_spec.rb') ||
    name.endsWith('Test.java') ||
    name.endsWith('Test.php') ||
    n.endsWith('.d.ts') ||
    n.includes('.stories.') ||
    n.includes('.story.') ||
    n.includes('.cy.') ||
    n.endsWith('.min.js')
  )
}
/** A directory, or one dotted part of a file name, that says its content only accompanies the application. */
const isCompanionName = (name: string): boolean => {
  const stem = stemOf(name)
  return (
    isTestTreeDir(name) ||
    stem === 'fixture' ||
    stem === 'mock' ||
    stem === 'seed' ||
    stem === 'doc' ||
    stem === 'example' ||
    stem === 'sample'
  )
}

/**
 * Whether a repo-relative path is a test, fixture, seed, documentation or example file, or lies in a tree of them. Only a
 * whole directory name or a whole dotted part of the file name counts: `config.example.ts` does, `seeding-plan.ts` does not.
 */
export function isNonProductionPath(path: string): boolean {
  const dirs = path.split('/')
  const file = dirs.pop() ?? ''
  return (
    dirs.some(isCompanionName) ||
    isTestFile(file) ||
    file.split('.').slice(0, -1).some(isCompanionName)
  )
}
