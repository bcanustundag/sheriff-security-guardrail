export type Status = 'verified' | 'self-attested' | 'open' | 'not-applicable'

export type Entry = {
  id: string
  date: string
  topic: string
  subject: string
  decision: string
  status: Status
  check: string
}

export type Topic = { id: string; title: string }

/** What a guard stopped: a secret file's name, or the kind of value in a prompt. Never a value. */
export type GuardEvent = {
  time: string
  kind: 'read-blocked' | 'read-allowed-once' | 'prompt-blocked'
  what: string
}

export type Guard = {
  events: GuardEvent[]
  /** The user allowed the next read of a secret file, once. */
  allowOnce: boolean
  /** The user allowed secret files for this project. */
  allowAlways: boolean
}

export type Panel = {
  /** The project whose `security/ledger.json` is shown. */
  cwd: string
  entries: Entry[]
  topics: Topic[]
  /** One line describing the project, from `security/profile.json`. */
  profile: string
  /** How strictly each topic is treated: strict, standard, light or off. */
  levels: Record<string, string>
  guard: Guard
  /** Whether the panel lists every open question or only the first few. */
  showAllOpen: boolean
  /** The last line to tell the person: a pack was built, or a read failed. */
  note: string
}

declare module 'claude-code' {
  interface PluginState {
    'sheriff-security-guardrail': { panel: Shaped<Panel> }
  }
}
