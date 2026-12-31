// Teamlist's made-up data: two organizations with their people and tasks, and notices for everybody. By path of the document.
export const DATA = {
  'notices/welcome': { text: 'Teamlist is free for small teams.' },
  'orgs/north': { name: 'north' },
  'orgs/north/members/ada': { role: 'admin' },
  'orgs/north/plans/current': { price: 'north pays 40 a month' },
  'orgs/north/tasks/first': { title: 'first of north', done: false },
  'orgs/south': { name: 'south' },
  'orgs/south/members/cleo': { role: 'admin' },
  'orgs/south/members/bob': { role: 'member' },
  'orgs/south/plans/current': { price: 'south pays 90 a month' },
  'orgs/south/tasks/first': { title: 'first of south', done: false },
  'users/ada': { org: 'north' },
  'users/bob': { org: 'south' },
  'users/cleo': { org: 'south' },
}
