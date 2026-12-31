import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

import type { Entry, Guard, GuardEvent, Panel, Status, Topic } from '../types'

const BASELINE = '/sheriff-security-guardrail:baseline'
const PANE = 'security-ledger'
// How many open questions the panel lists before "Show more".
const FEW = 3
const TITLE = 'Sheriff · security ledger'
// The tool's own mascot: a gruff sheriff, shown as a star.
const BADGE = '★ Sheriff'
const LEDGER = 'security/ledger.json'
const PROFILE = 'security/profile.json'

const EMPTY: Panel = {
  cwd: '',
  entries: [],
  topics: [],
  profile: '',
  levels: {},
  guard: { events: [], allowOnce: false, allowAlways: false },
  showAllOpen: false,
  note: '',
}
const panel = atom(
  { plugin: 'sheriff-security-guardrail', key: 'panel' } as const,
  EMPTY,
  { shape: 'panel-4' },
)

const LABEL: Record<Status, string> = {
  verified: 'verified',
  'self-attested': 'stated',
  open: 'open',
  'not-applicable': 'n/a',
}
const COLOR: Record<Status, string> = {
  verified: 'success',
  'self-attested': 'suggestion',
  open: 'warning',
  'not-applicable': 'inactive',
}

const clip = (text: string, max: number) =>
  text.length > max ? `${text.slice(0, max - 1)}…` : text

const count = (entries: Entry[], status: Status) =>
  entries.filter(entry => entry.status === status).length

function parseEntries(text: string): Entry[] {
  const raw = (JSON.parse(text) as { entries?: unknown }).entries
  if (!Array.isArray(raw)) return []

  return raw
    .filter(one => !(one as Record<string, unknown>).superseded_by)
    .map(one => {
    const e = one as Record<string, unknown>

    return {
      id: String(e.id ?? ''),
      date: String(e.date ?? ''),
      topic: String(e.topic ?? ''),
      subject: String(e.subject ?? ''),
      decision: String(e.decision ?? ''),
      // Verified without a stored run is someone's word: the ledger ran no check.
      status:
        e.status === 'verified' && !e.run
          ? 'self-attested'
          : (String(e.status ?? 'self-attested') as Status),
      check: String(e.check ?? ''),
    }
  })
}

const path = (cwd: string) => `${cwd}/${LEDGER}`

type Profile = {
  facts?: { domain?: string; data?: string[]; stage?: string; exposure?: string }
  chat_facts?: Record<string, { value: string }>
  levels?: Record<string, { level: string }>
}

async function loadProfile($: EngineInterface, cwd: string) {
  try {
    if (!(await $.fs.exists(`${cwd}/${PROFILE}`))) {
      await update($, panel, now => ({ ...now, profile: '', levels: {} }))

      return
    }
    const raw = JSON.parse(await $.fs.read(`${cwd}/${PROFILE}`)) as Profile
    const said = raw.chat_facts ?? {}
    const fact = (key: 'domain' | 'stage' | 'exposure') =>
      said[key]?.value ?? raw.facts?.[key] ?? 'unknown'
    const data = (raw.facts?.data ?? []).join(', ') || 'no personal data found'
    const levels: Record<string, string> = {}
    for (const [topic, item] of Object.entries(raw.levels ?? {})) {
      levels[topic] = item.level
    }
    await update($, panel, now => ({
      ...now,
      profile: `${fact('domain')} · ${data} · ${fact('stage')} · ${fact('exposure')}`,
      levels,
    }))
  } catch {
    await update($, panel, now => ({ ...now, profile: '', levels: {} }))
  }
}

// The guards' notes and the user's answers to them are kept by the scripts, which also apply
// an answer: `action` is list, allow-once, cancel-once, dismiss or always (with on or off).
async function guardDo($: EngineInterface, cwd: string, action: string, value?: string) {
  try {
    const argv = ['python3', `${$.plugin.root}/scripts/guard_events.py`, action, cwd]
    const ran = await $.process.run(value === undefined ? argv : [...argv, value], {
      timeoutMs: 15000,
    })
    if (ran.exitCode !== 0) return
    const raw = JSON.parse(ran.stdout) as {
      events?: GuardEvent[]
      allow_once?: boolean
      allow_always?: boolean
    }
    const guard: Guard = {
      events: raw.events ?? [],
      allowOnce: raw.allow_once === true,
      allowAlways: raw.allow_always === true,
    }
    await update($, panel, now => ({ ...now, guard }))
  } catch {
    // The band shows what it last knew.
  }
}

async function load($: EngineInterface) {
  const { cwd } = await read($, panel)
  if (cwd === '') return
  await guardDo($, cwd, 'list')
  await loadProfile($, cwd)
  try {
    if (!(await $.fs.exists(path(cwd)))) {
      await update($, panel, now => ({ ...now, entries: [] }))

      return
    }
    const entries = parseEntries(await $.fs.read(path(cwd)))
    await update($, panel, now => ({ ...now, entries }))
  } catch (error) {
    await update($, panel, now => ({
      ...now,
      note: `Could not read ${LEDGER}: ${String(error)}`,
    }))
  }
}

// A session can start in a subfolder; the ledger is at the project's root. The
// scripts decide which folder that is, so the panel asks them.
async function projectRoot($: EngineInterface, cwd: string) {
  try {
    const ran = await $.process.run(
      ['python3', `${$.plugin.root}/scripts/common.py`, 'root', cwd],
      { timeoutMs: 15000 },
    )

    return (ran.exitCode === 0 && ran.stdout.trim()) || cwd
  } catch {
    return cwd
  }
}

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    const started = await next(e)
    let topics: Topic[] = []
    try {
      const config = JSON.parse(await $.fs.read(`${$.plugin.root}/topics.json`)) as {
        topics: Topic[]
      }
      topics = config.topics.map(topic => ({ id: topic.id, title: topic.title }))
    } catch {
      topics = []
    }
    const root = await projectRoot($, e.cwd)
    await update($, panel, now => ({ ...now, cwd: root, topics }))
    await load($)
    await $.command.register({
      name: 'security-ledger',
      description: 'Show the security decision ledger in a panel',
    })
    void $.ui.open({ id: PANE, title: TITLE })

    return started
  })

  on('command.run', { command: 'security-ledger' }, async $ => {
    await load($)
    await $.ui.open({ id: PANE, title: TITLE })

    return { text: 'Security ledger panel opened.' }
  })

  // The ledger changes when Claude runs ledger.py, so read it again after each
  // command; a missing or unchanged file costs one small read.
  on('tool.call', { tool: 'Bash' }, async ($, e, next) => {
    const ran = await next(e)
    await load($)

    return ran
  }).catch(($, e, next) => next(e))

  // The band above the prompt: one line that is always in view, with the panel a press away.
  // A folder with no profile and no ledger is not a guarded project, so it gets no row.
  // A refused read or a stopped prompt runs no command, so the band is told here.
  on('tool.call', { tool: 'Read' }, async ($, e, next) => {
    const ran = await next(e)
    await load($)

    return ran
  }).catch(($, e, next) => next(e))

  on('prompt.submit', async ($, e, next) => {
    const sent = await next(e)
    await load($)

    return sent
  }).catch(($, e, next) => next(e))

  on('ui.render', { component: 'AbovePrompt' }, async ($, e, next) => {
    const { cwd, entries, profile, levels, guard } = await read($, panel)
    const blocked = guard.events.filter(event => event.kind !== 'read-allowed-once')
    const last = blocked[blocked.length - 1]
    const hasGuard = last !== undefined || guard.allowOnce || guard.allowAlways
    if (e.props.hasSurvey || (profile === '' && entries.length === 0 && !hasGuard)) {
      return next(e)
    }

    const { Box, Button, Text } = $.ui.resolve(e)
    const act = (action: string, value?: string) => () => guardDo($, cwd, action, value)

    // Something was stopped, or an allowance is in force: that comes first, with the answers.
    if (hasGuard) {
      return (
        <Box flexDirection="row" gap="sm" alignItems="center" flexWrap="wrap">
          <Text weight="semibold" color="warning">{BADGE}</Text>
          {guard.allowAlways ? (
            <Text color="warning">Secret files can be read in this project</Text>
          ) : guard.allowOnce ? (
            <Text color="warning">The next secret-file read is allowed once: ask again</Text>
          ) : last?.kind === 'prompt-blocked' ? (
            <Text color="warning">Prompt stopped: it contained {last.what}</Text>
          ) : last?.kind === 'audit-found' ? (
            <Text color="warning">Dependency audit: {last.what}</Text>
          ) : last?.kind === 'output-redacted' ? (
            <Text color="warning">Removed from a command's output: {last.what}</Text>
          ) : (
            <Text color="warning">Blocked: read of {last?.what ?? 'a secret file'}</Text>
          )}
          {guard.allowAlways && (
            <Button key="guard-block" label="Block again" onPress={act('always', 'off')} />
          )}
          {!guard.allowAlways && guard.allowOnce && (
            <Button key="guard-cancel" label="Cancel" onPress={act('cancel-once')} />
          )}
          {!guard.allowAlways && !guard.allowOnce && last?.kind === 'read-blocked' && (
            <Button key="guard-once" label="Allow once" onPress={act('allow-once')} />
          )}
          {!guard.allowAlways && !guard.allowOnce && last?.kind === 'read-blocked' && (
            <Button key="guard-always" label="Always allow" onPress={act('always', 'on')} />
          )}
          {last !== undefined && (
            <Button key="guard-dismiss" label="Dismiss" onPress={act('dismiss')} />
          )}
        </Box>
      )
    }

    const open = count(entries, 'open')
    const strict = Object.values(levels).filter(level => level === 'strict').length

    return (
      <Box flexDirection="row" gap="sm" alignItems="center">
        <Text weight="semibold" color="warning">{BADGE}</Text>
        {entries.length === 0 ? (
          <Text color="warning">no baseline yet</Text>
        ) : open > 0 ? (
          <Text color="warning">{open} open</Text>
        ) : (
          <Text color="success">no open questions</Text>
        )}
        <Text dimColor>·</Text>
        <Text dimColor>
          {count(entries, 'verified')} verified · {count(entries, 'self-attested')} stated
          {strict > 0 ? ` · ${strict} strict` : ''}
        </Text>
        {entries.length === 0 && (
          <Button
            key="run-baseline"
            label="Run baseline"
            onPress={async () => {
              // The press is the person's go-ahead: run the command as if they typed it.
              try {
                await $.command.run({ command: BASELINE.slice(1) })
              } catch {
                // Where a command can't be started for them, leave it in the box to send.
                const { isFilled } = await $.prompt.fill({ text: BASELINE })
                if (!isFilled) $.ui.toast(`Type ${BASELINE} to record what the code already does`)
              }
            }}
          />
        )}
        <Button
          key="open-ledger"
          label="Ledger"
          onPress={() => $.ui.open({ id: PANE, title: TITLE })}
        />
      </Box>
    )
  })

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const { Box, Text, Button } = $.ui.resolve(e)
    const { cwd, entries, topics, profile, levels, guard, showAllOpen, note } = await read($, panel)
    // Strict topics first: those are the questions that matter most for this project.
    const open = entries
      .filter(entry => entry.status === 'open')
      .sort((a, b) => Number(levels[b.topic] === 'strict') - Number(levels[a.topic] === 'strict'))
    const shown = showAllOpen ? open : open.slice(0, FEW)

    // The person's answers to an open question, from its card.
    const askClaude = (entry: Entry) => async () => {
      const text =
        `Work on open security question ${entry.id} (${entry.subject}): ${entry.decision} ` +
        `Propose what would close it and ask me before changing code. When it is settled, replace ` +
        `the entry with ledger.py resolve --id ${entry.id}.`
      try {
        await $.prompt.submit({ text, consent: `Pressed Ask Claude on ${entry.id}` })
      } catch {
        await $.prompt.fill({ text })
      }
    }
    const acceptRisk = (entry: Entry) => async () => {
      try {
        const ran = await $.process.run(
          [
            'python3', `${$.plugin.root}/scripts/ledger.py`, 'resolve', '--project', cwd,
            '--id', entry.id,
            '--decision', `Risk accepted by the project owner, no change planned. The question was: ${entry.decision}`,
            '--detail', 'accepted_risk=yes',
          ],
          { timeoutMs: 20000 },
        )
        await update($, panel, now => ({
          ...now,
          note: ran.exitCode === 0
            ? `${entry.id} is recorded as an accepted risk.`
            : `Could not record it: ${ran.stderr.trim().split('\n').slice(-1)[0] ?? 'no output'}`,
        }))
      } catch (error) {
        await update($, panel, now => ({ ...now, note: `Could not record it: ${String(error)}` }))
      }
      await load($)
    }
    const recent = entries.filter(entry => entry.status !== 'open').slice(-5).reverse()
    const known = new Set(topics.map(topic => topic.id))
    const rows: Topic[] = [
      ...topics,
      ...[...new Set(entries.map(entry => entry.topic))]
        .filter(id => !known.has(id))
        .map(id => ({ id, title: id })),
    ]

    const build = async () => {
      await update($, panel, now => ({ ...now, note: 'Building the evidence pack…' }))
      try {
        const ran = await $.process.run(
          ['python3', `${$.plugin.root}/scripts/build_pack.py`, '--project', cwd],
          { timeoutMs: 60000 },
        )
        const said = (ran.exitCode === 0 ? ran.stdout : ran.stderr).trim().split('\n')
        await update($, panel, now => ({
          ...now,
          note:
            ran.exitCode === 0
              ? `Evidence pack written to security/evidence-pack/. ${said.slice(1).join(' ')}`
              : `The pack generator failed: ${said.slice(-1)[0] ?? 'no output'}`,
        }))
      } catch (error) {
        await update($, panel, now => ({
          ...now,
          note: `The pack generator could not run: ${String(error)}`,
        }))
      }
    }
    const refresh = async () => {
      await update($, panel, now => ({ ...now, note: '' }))
      await load($)
    }

    const rich = e.surface !== 'terminal'
    const verified = count(entries, 'verified')
    const stated = count(entries, 'self-attested')
    const small = rich ? ({ size: 'caption' } as const) : {}
    const share = (n: number, total: number) => (total === 0 ? 0 : Math.round((n * 100) / total))
    const titleOf = (id: string) => rows.find(topic => topic.id === id)?.title ?? id
    // One bar for a set of decisions: green verified, blue stated, amber open.
    const bar = (mine: Entry[]) => {
      const parts = (['verified', 'self-attested', 'open'] as const)
        .map(status => ({ status, n: count(mine, status) }))
        .filter(part => part.n > 0)
      const total = parts.reduce((sum, part) => sum + part.n, 0)

      return (
        <Box
          flexDirection="row"
          width="100%"
          height={rich ? 0.4 : 1}
          backgroundColor="promptBorder"
          overflow="hidden"
        >
          {parts.map(part => (
            <Box
              width={`${share(part.n, total)}%`}
              height={rich ? 0.4 : 1}
              backgroundColor={COLOR[part.status]}
            />
          ))}
        </Box>
      )
    }
    const tile = (key: string, n: number, label: string, color: string) => (
      <Box
        flexDirection="column"
        flexGrow={1}
        alignItems="center"
        borderStyle="round"
        borderColor={color}
        borderDimColor={n === 0}
        paddingX={1}
      >
        <Text key={key} weight="bold" color={n === 0 ? 'inactive' : color} {...(rich ? ({ size: 'title' } as const) : {})}>
          {String(n)}
        </Text>
        <Text dimColor {...small}>{label}</Text>
      </Box>
    )
    const light = (isGood: boolean, label: string) => (
      <Box flexDirection="row" gap={1} alignItems="center">
        <Text color={isGood ? 'success' : 'warning'}>●</Text>
        <Text {...small}>{label}</Text>
      </Box>
    )
    const stopped = guard.events.filter(event => event.kind !== 'read-allowed-once').length

    return (
      <Box flexDirection="column" gap={1}>
        <Box flexDirection="row" justifyContent="space-between" alignItems="center">
          <Text weight="semibold" color="warning">{BADGE}</Text>
          <Text dimColor wrap="truncate-start" {...small}>
            {cwd === '' ? 'No project' : cwd.split('/').slice(-1)[0]}
          </Text>
        </Box>

        {profile === '' ? (
          <Text dimColor {...small}>The project is profiled on the first prompt.</Text>
        ) : (
          <Box flexDirection="row" flexWrap="wrap" gap={1}>
            {profile.split(' · ').map(fact => (
              <Box borderStyle="round" borderDimColor paddingX={1}>
                <Text {...small}>{fact}</Text>
              </Box>
            ))}
          </Box>
        )}

        {entries.length === 0 ? (
          <Box flexDirection="column" alignItems="center" gap={1} borderStyle="round" borderDimColor padding={1}>
            <Text weight="semibold">No decisions recorded yet</Text>
            <Button
              key="pane-baseline"
              variant="primary"
              onPress={async () => {
                try {
                  await $.command.run({ command: BASELINE.slice(1) })
                } catch {
                  await $.prompt.fill({ text: BASELINE })
                }
              }}
            >
              Run baseline
            </Button>
          </Box>
        ) : (
          <Box flexDirection="column" gap={1}>
            {bar(entries)}
            <Box flexDirection="row" gap={1}>
              {tile('n-verified', verified, 'verified', 'success')}
              {tile('n-stated', stated, 'stated', 'suggestion')}
              {tile('n-open', open.length, 'open', 'warning')}
            </Box>
          </Box>
        )}

        <Box flexDirection="row" flexWrap="wrap" columnGap={2}>
          {light(true, 'Prompts checked')}
          {light(!guard.allowAlways, guard.allowAlways ? 'Secret files readable' : 'Secret files blocked')}
          {stopped > 0 && <Text dimColor {...small}>{stopped} stopped</Text>}
        </Box>

        {open.length > 0 && (
          <Box flexDirection="column" gap={1}>
            <Text weight="semibold" color="warning">Needs your decision · {open.length}</Text>
            {shown.map(entry => (
              <Box flexDirection="column" borderStyle="round" borderColor="warning" borderDimColor paddingX={1}>
                <Text weight="medium">{entry.subject}</Text>
                <Text dimColor {...small}>{clip(entry.decision, 150)}</Text>
                <Text dimColor {...small}>{titleOf(entry.topic)}  ·  {entry.id}</Text>
                <Box flexDirection="row" justifyContent="flex-end" marginTop={rich ? 'xs' : 0}>
                  <Box flexDirection="row" gap={1}>
                    <Button key={`accept-${entry.id}`} onPress={acceptRisk(entry)}>
                      Accept risk
                    </Button>
                    <Button key={`ask-${entry.id}`} variant="secondary" onPress={askClaude(entry)}>
                      Ask Claude
                    </Button>
                  </Box>
                </Box>
              </Box>
            ))}
            {open.length > FEW && (
              <Box flexDirection="row" justifyContent="center">
              <Button
                key="toggle-open"
               
                onPress={() => update($, panel, now => ({ ...now, showAllOpen: !now.showAllOpen }))}
              >
                {showAllOpen ? 'Show fewer' : `Show ${open.length - FEW} more`}
              </Button>
              </Box>
            )}
          </Box>
        )}

        <Box flexDirection="column" gap={rich ? 'sm' : 0}>
          <Text weight="semibold">Topics</Text>
          {rows.map(topic => {
            const mine = entries.filter(entry => entry.topic === topic.id)
            const level = levels[topic.id]
            const isOptional = level === 'light' || level === 'off'

            return (
              <Box flexDirection="column">
                <Box flexDirection="row" justifyContent="space-between" gap={2}>
                  <Text dimColor={mine.length === 0} {...small}>
                    {topic.title}
                    {level === 'strict' && <Text color="warning"> strict</Text>}
                  </Text>
                  <Text dimColor {...small}>
                    {mine.length > 0 ? String(mine.length) : isOptional ? 'not required' : 'none'}
                  </Text>
                </Box>
                {(mine.length > 0 || !isOptional) && bar(mine)}
              </Box>
            )
          })}
          <Box flexDirection="row" gap={2}>
            <Text color="success" {...small}>■ verified</Text>
            <Text color="suggestion" {...small}>■ stated</Text>
            <Text color="warning" {...small}>■ open</Text>
          </Box>
        </Box>

        {recent.length > 0 && (
          <Box flexDirection="column">
            <Text weight="semibold">Latest</Text>
            {recent.map(entry => (
              <Box flexDirection="row" gap={1}>
                <Text color={COLOR[entry.status]}>●</Text>
                <Text wrap="truncate-end" {...small}>{entry.subject}</Text>
                <Text dimColor {...small}>{entry.id}</Text>
              </Box>
            ))}
          </Box>
        )}

        <Box flexDirection="row" justifyContent="flex-end" gap={1}>
          <Button key="refresh" variant="secondary" onPress={refresh}>
            Refresh
          </Button>
          <Button key="build-pack" variant="primary" onPress={build}>
            Build evidence pack
          </Button>
        </Box>
        {note !== '' && <Text dimColor {...small}>{note}</Text>}
      </Box>
    )
  })
}
