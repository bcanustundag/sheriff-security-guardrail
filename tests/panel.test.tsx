import { expect, test } from 'claude-code/testing'

const PANE = {
  plugin: 'sheriff-security-guardrail',
  component: 'Pane',
  requestId: 'security-ledger',
  props: {
    title: 'Sheriff · security ledger',
    isFocused: false,
    bodyColumns: 40,
    placement: 'dock',
    scroll: { offset: 0, bodyRows: 40 },
    view: {},
  },
} as const

const TOPICS = JSON.stringify({
  topics: [
    { id: 'personal-data', title: 'Personal data' },
    { id: 'authentication', title: 'Authentication and sessions' },
    { id: 'logging', title: 'Logging and errors' },
  ],
})

const entry = (id: string, topic: string, subject: string, status: string) => ({
  id,
  date: '2026-12-29T10:00:00Z',
  topic,
  subject,
  decision: `decision for ${subject}`,
  status,
  check: status === 'verified' ? 'test passed' : '',
  ...(status === 'verified' ? { run: { command: 'npm test', exit_code: 0 } } : {}),
})

const LEDGER = JSON.stringify({
  version: 1,
  entries: [
    entry('D-0001', 'personal-data', 'signups table', 'verified'),
    entry('D-0002', 'personal-data', 'retention', 'open'),
    entry('D-0003', 'authentication', 'rate limit', 'open'),
    { ...entry('D-0006', 'authentication', 'only said to be verified', 'verified'), run: undefined },
    { ...entry('D-0004', 'authentication', 'replaced one', 'open'), superseded_by: 'D-0005' },
  ],
})

const PROFILE = JSON.stringify({
  facts: { domain: 'health', data: ['personal', 'special'], stage: 'unknown', exposure: 'public' },
  chat_facts: { stage: { value: 'production' } },
  levels: {
    'personal-data': { level: 'strict' },
    authentication: { level: 'standard' },
    logging: { level: 'light' },
  },
})

test('the panel shows counts, open questions and coverage', async ($, on) => {
  on('command.register', () => ({ value: { command: 'security-ledger' } }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('fs.exists', () => ({ value: true }))
  on('fs.read', (_, e) => {
    const path = String(e.path)

    return {
      value: path.endsWith('topics.json')
        ? TOPICS
        : path.endsWith('profile.json')
          ? PROFILE
          : LEDGER,
    }
  })

  await $.session.start({ cwd: '/proj', surface: 'desktop', isInteractive: true })

  for (const surface of ['terminal', 'desktop'] as const) {
    const ui = await $.ui.mount({ ...PANE, surface })

    for (const label of [/^verified$/, /^stated$/, /^open$/]) {
      expect(await ui.find({ type: 'Text', text: label })).toBeDefined()
    }
    expect(
      (await ui.find({ type: 'Text', text: /Needs your decision/ }))?.text,
    ).toBe('Needs your decision · 2')
    expect(await ui.find({ type: 'Text', text: /rate limit/ })).toBeDefined()
    // An entry replaced by a later decision is history and is not shown.
    expect(await ui.find({ type: 'Text', text: /replaced one/ })).toBeUndefined()
    // A light topic with nothing recorded is not a gap.
    expect(await ui.find({ type: 'Text', text: /not required/ })).toBeDefined()
    // What the conversation said wins over what the scan found.
    expect(await ui.find({ type: 'Text', text: /^health$/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /^personal, special$/ })).toBeDefined()
    expect(await ui.find({ type: 'Button', text: /Build evidence pack/ })).toBeDefined()
    await ui.unmount()
  }
})

test('a project with no ledger shows an empty panel', async ($, on) => {
  on('command.register', () => ({ value: { command: 'security-ledger' } }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('fs.exists', () => ({ value: false }))
  on('fs.read', () => ({ value: TOPICS }))

  await $.session.start({ cwd: '/empty', surface: 'desktop', isInteractive: true })
  const ui = await $.ui.mount({ ...PANE, surface: 'desktop' })

  expect(
    (await ui.find({ type: 'Text', text: /No decisions/ }))?.text,
  ).toBe('No decisions recorded yet')
  await ui.unmount()
})

test('a session started in a subfolder reads the ledger at the project root', async ($, on) => {
  const asked: string[] = []
  on('command.register', () => ({ value: { command: 'security-ledger' } }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('process.run', () => ({ value: { exitCode: 0, stdout: '/proj\n', stderr: '' } }))
  on('fs.exists', (_, e) => {
    asked.push(String(e.path))

    return { value: true }
  })
  on('fs.read', (_, e) => ({
    value: String(e.path).endsWith('topics.json')
      ? TOPICS
      : String(e.path).endsWith('profile.json')
        ? PROFILE
        : LEDGER,
  }))

  await $.session.start({ cwd: '/proj/src/lib', surface: 'desktop', isInteractive: true })

  expect(asked.includes('/proj/security/ledger.json')).toBe(true)
  expect(asked.some(path => path.startsWith('/proj/src'))).toBe(false)
})

test('an open question can be accepted as a risk from its card, and long lists collapse', async ($, on) => {
  const ran: string[][] = []
  const many = JSON.stringify({
    entries: [1, 2, 3, 4, 5].map(n => entry(`D-000${n}`, 'authentication', `question ${n}`, 'open')),
  })
  on('command.register', () => ({ value: { command: 'security-ledger' } }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('process.run', (_, e) => {
    ran.push([...e.argv])

    return { value: { exitCode: 0, stdout: '/proj\n', stderr: '' } }
  })
  on('fs.exists', () => ({ value: true }))
  on('fs.read', (_, e) => ({
    value: String(e.path).endsWith('topics.json')
      ? TOPICS
      : String(e.path).endsWith('profile.json')
        ? PROFILE
        : many,
  }))

  await $.session.start({ cwd: '/proj', surface: 'desktop', isInteractive: true })
  const ui = await $.ui.mount({ ...PANE, surface: 'desktop' })

  expect(await ui.find({ type: 'Text', text: /^question 3$/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /^question 4$/ })).toBeUndefined()
  await ui.press({ key: 'toggle-open' })
  expect(await ui.find({ type: 'Text', text: /^question 5$/ })).toBeDefined()

  await ui.press({ key: 'accept-D-0002' })
  const call = ran.find(argv => argv.includes('resolve'))
  expect(call?.includes('D-0002')).toBe(true)
  expect(call?.includes('accepted_risk=yes')).toBe(true)
  await ui.unmount()
})
