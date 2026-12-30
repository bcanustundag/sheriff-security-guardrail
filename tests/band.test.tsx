import { expect, test } from 'claude-code/testing'

const BAND = {
  plugin: 'sheriff-security-guardrail',
  component: 'AbovePrompt',
  requestId: 'above-prompt',
  props: {
    hasSurvey: false,
    isCollapsed: false,
    isWorking: false,
    maxRows: 6,
    bodyColumns: 80,
    scroll: { offset: 0, bodyRows: 6 },
    view: {},
  },
} as const

const TOPICS = JSON.stringify({ topics: [{ id: 'personal-data', title: 'Personal data' }] })

const entry = (id: string, status: string) => ({
  id,
  date: '2026-12-29T10:00:00Z',
  topic: 'personal-data',
  subject: `subject ${id}`,
  decision: `decision ${id}`,
  status,
  check: '',
  ...(status === 'verified' ? { run: { command: 'npm test', exit_code: 0 } } : {}),
})

const PROFILE = JSON.stringify({
  facts: { domain: 'general', data: ['personal'], stage: 'production', exposure: 'public' },
  levels: { 'personal-data': { level: 'strict' }, logging: { level: 'light' } },
})

function engine(
  on: Parameters<Parameters<typeof test>[1]>[1],
  files: { ledger?: string; profile?: string },
  run: (argv: string[]) => string = () => '/proj\n',
) {
  on('command.register', () => ({ value: { command: 'security-ledger' } }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('process.run', (_, e) => ({
    value: { exitCode: 0, stdout: run([...e.argv]), stderr: '' },
  }))
  on('fs.exists', (_, e) => {
    const path = String(e.path)

    return {
      value: path.endsWith('profile.json')
        ? files.profile !== undefined
        : files.ledger !== undefined,
    }
  })
  on('fs.read', (_, e) => {
    const path = String(e.path)

    return {
      value: path.endsWith('topics.json')
        ? TOPICS
        : path.endsWith('profile.json')
          ? (files.profile ?? '{}')
          : (files.ledger ?? '{}'),
    }
  })
}

test('the band shows open questions and counts above the prompt', async ($, on) => {
  engine(on, {
    profile: PROFILE,
    ledger: JSON.stringify({
      entries: [entry('D-0001', 'verified'), entry('D-0002', 'open'), entry('D-0003', 'self-attested')],
    }),
  })
  await $.session.start({ cwd: '/proj', surface: 'desktop', isInteractive: true })

  for (const surface of ['terminal', 'desktop'] as const) {
    const ui = await $.ui.mount({ ...BAND, surface })

    expect((await ui.find({ type: 'Text', text: /open$/ }))?.text).toBe('1 open')
    expect((await ui.find({ type: 'Text', text: /verified/ }))?.text).toBe(
      '1 verified · 1 stated · 1 strict',
    )
    expect(await ui.find({ type: 'Button', text: /Ledger/ })).toBeDefined()
    await ui.unmount()
  }
})

test('with nothing open the band says so', async ($, on) => {
  engine(on, { profile: PROFILE, ledger: JSON.stringify({ entries: [entry('D-0001', 'verified')] }) })
  await $.session.start({ cwd: '/proj', surface: 'desktop', isInteractive: true })
  const ui = await $.ui.mount({ ...BAND, surface: 'desktop' })

  expect((await ui.find({ type: 'Text', text: /no open/ }))?.text).toBe('no open questions')
  await ui.unmount()
})

test('a blocked read is shown in the band with the answers to it', async ($, on) => {
  const ran: string[][] = []
  let guard = {
    events: [{ time: '2026-12-29T10:00:00Z', kind: 'read-blocked', what: '.env' }],
    allow_once: false,
    allow_always: false,
  }
  engine(
    on,
    { profile: PROFILE, ledger: JSON.stringify({ entries: [entry('D-0001', 'verified')] }) },
    argv => {
      ran.push(argv)
      if (argv.includes('allow-once')) guard = { ...guard, allow_once: true }

      return argv.some(part => part.endsWith('guard_events.py')) ? JSON.stringify(guard) : '/proj\n'
    },
  )
  await $.session.start({ cwd: '/proj', surface: 'desktop', isInteractive: true })

  const ui = await $.ui.mount({ ...BAND, surface: 'desktop' })
  expect((await ui.find({ type: 'Text', text: /Blocked/ }))?.text).toBe('Blocked: read of .env')
  expect(await ui.find({ type: 'Button', text: /Always allow/ })).toBeDefined()

  await ui.press({ key: 'guard-once' })
  expect(ran.some(argv => argv.includes('allow-once') && argv.includes('/proj'))).toBe(true)
  expect(await ui.find({ type: 'Text', text: /allowed once/ })).toBeDefined()
  await ui.unmount()
})

test('a project with no decisions yet runs the baseline from the band', async ($, on) => {
  const ran: string[] = []
  engine(on, { profile: PROFILE, ledger: JSON.stringify({ entries: [] }) })
  on('command.run', (_, e) => {
    ran.push(e.command)

    return { text: '' }
  })
  await $.session.start({ cwd: '/proj', surface: 'desktop', isInteractive: true })
  const ui = await $.ui.mount({ ...BAND, surface: 'desktop' })

  expect(await ui.find({ type: 'Text', text: /no baseline yet/ })).toBeDefined()
  await ui.press({ key: 'run-baseline' })
  expect(ran).toEqual(['sheriff-security-guardrail:baseline'])
  await ui.unmount()
})
