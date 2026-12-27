// Agent-owned display terminal state for ACP v2.
//
// In v2, terminals are display-only streams owned by the agent: `terminal_update` delivers patch
// metadata, authoritative output snapshots and exit status, while `terminal_output_chunk` appends
// independently base64-encoded bytes. Chunk boundaries may split UTF-8 code points, ANSI escape
// sequences, or CRLF pairs, so each terminal keeps a streaming `TextDecoder` and
// `TerminalOutputSanitizer`.

import type * as acp from '@agentclientprotocol/sdk/experimental/v2/unstable'
import type { TaskLogResult } from '@shared/agent-host'
import { sliceTextAsTaskLog, type TaskLogReadOptions } from '../agy-task-log'

/** Maximum decoded text retained per terminal so long-running commands stay bounded in memory. */
const TERMINAL_TEXT_LIMIT = 256 * 1024
/** Tail limit for `AgentConnection.taskOutput` (8 KiB). */
export const TASK_OUTPUT_BYTES = 8 * 1024

export interface V2TerminalState {
  readonly terminalId: string
  command: string | null
  cwd: string | null
  size: { cols: number; rows: number } | null
  exitStatus: { exitCode: number | null; signal: string | null } | null
  canCancel: boolean
  startedAt: number
  endedAt: number | null
  /** Decoded output text accumulated since the latest snapshot. */
  text: string
  /** True when earlier text was trimmed to stay under `TERMINAL_TEXT_LIMIT`. */
  truncated: boolean
  /** Tool call IDs referencing this terminal through a `terminal` ToolCallContent item. */
  readonly toolCallIds: Set<string>
  meta: Record<string, unknown> | null
  decoder: InstanceType<typeof TextDecoder>
  sanitizer: TerminalOutputSanitizer
}

/**
 * Applies ACP v2 key-level `_meta` patch semantics: omitted leaves stored metadata unchanged,
 * `null` clears it, `null` keys remove entries, and other values replace keys whole.
 */
export function patchMeta(
  current: Record<string, unknown> | null,
  patch: Record<string, unknown> | null | undefined,
): Record<string, unknown> | null {
  if (patch === undefined) return current
  if (patch === null) return null
  const next: Record<string, unknown> = current ? { ...current } : {}
  for (const [key, value] of Object.entries(patch)) {
    if (value === null) delete next[key]
    else next[key] = value
  }
  return Object.keys(next).length > 0 ? next : null
}

const ESC_CODE = 0x1b
const BEL_CODE = 0x07
const CR_CODE = 0x0d
const LF_CODE = 0x0a
const ESC = String.fromCharCode(ESC_CODE)

/** Maximum pending escape bytes retained before flushing an unterminated sequence as plain text. */
const MAX_PENDING_ESCAPE = 4 * 1024

type EscapeState = 'ground' | 'esc' | 'csi_param' | 'csi_intermediate' | 'osc' | 'osc_esc'

/**
 * Streaming ANSI/CRLF sanitizer that holds trailing incomplete escape sequences and a single
 * trailing `\r` across chunk boundaries so chunked output matches whole-string sanitization.
 */
export class TerminalOutputSanitizer {
  private escState: EscapeState = 'ground'
  private escBuf = ''
  private pendingCr = false

  /** Sanitizes `decoded` and returns all resolved text, retaining any incomplete tail. */
  push(decoded: string): string {
    if (decoded === '') return ''
    return this.normalizeCr(this.stripAnsi(decoded))
  }

  /** Flushes any carried incomplete escape sequence or trailing `\r` at end of stream. */
  flush(): string {
    let out = ''
    if (this.escBuf !== '') {
      const leftover = this.escBuf
      this.escBuf = ''
      this.escState = 'ground'
      out += this.normalizeCr(leftover)
    }
    if (this.pendingCr) {
      this.pendingCr = false
      out += '\r'
    }
    return out
  }

  /** Discards all carried state before applying an authoritative output snapshot. */
  reset(): void {
    this.escState = 'ground'
    this.escBuf = ''
    this.pendingCr = false
  }

  private stripAnsi(input: string): string {
    if (this.escState === 'ground' && !input.includes(ESC)) return input

    let out = ''
    for (let i = 0; i < input.length; i++) {
      if (this.escState === 'ground') {
        const escIdx = input.indexOf(ESC, i)
        if (escIdx === -1) {
          out += input.slice(i)
          break
        }
        if (escIdx > i) out += input.slice(i, escIdx)
        this.escState = 'esc'
        this.escBuf = ESC
        i = escIdx
        continue
      }

      const code = input.charCodeAt(i)
      const ch = input[i]!

      switch (this.escState) {
        case 'esc':
          if (code === 0x5b) {
            this.escState = 'csi_param'
            this.escBuf += ch
          } else if (code === 0x5d) {
            this.escState = 'osc'
            this.escBuf += ch
          } else if (code >= 0x40 && code <= 0x5f) {
            // Single-character Fe escape: ESC [@-Z\-_] (CSI '[' and OSC ']' handled above).
            this.escState = 'ground'
            this.escBuf = ''
          } else {
            out += this.escBuf
            this.escState = 'ground'
            this.escBuf = ''
            i--
          }
          break

        case 'csi_param':
          if (code >= 0x40 && code <= 0x7e) {
            this.escState = 'ground'
            this.escBuf = ''
          } else if (code >= 0x30 && code <= 0x3f) {
            if (this.escBuf.length >= MAX_PENDING_ESCAPE) {
              out += this.escBuf
              this.escState = 'ground'
              this.escBuf = ''
              i--
            } else {
              this.escBuf += ch
            }
          } else if (code >= 0x20 && code <= 0x2f) {
            if (this.escBuf.length >= MAX_PENDING_ESCAPE) {
              out += this.escBuf
              this.escState = 'ground'
              this.escBuf = ''
              i--
            } else {
              this.escState = 'csi_intermediate'
              this.escBuf += ch
            }
          } else {
            out += this.escBuf
            this.escState = 'ground'
            this.escBuf = ''
            i--
          }
          break

        case 'csi_intermediate':
          if (code >= 0x40 && code <= 0x7e) {
            this.escState = 'ground'
            this.escBuf = ''
          } else if (code >= 0x20 && code <= 0x2f) {
            if (this.escBuf.length >= MAX_PENDING_ESCAPE) {
              out += this.escBuf
              this.escState = 'ground'
              this.escBuf = ''
              i--
            } else {
              this.escBuf += ch
            }
          } else {
            out += this.escBuf
            this.escState = 'ground'
            this.escBuf = ''
            i--
          }
          break

        case 'osc':
          if (code === BEL_CODE) {
            this.escState = 'ground'
            this.escBuf = ''
          } else if (code === ESC_CODE) {
            this.escState = 'osc_esc'
            this.escBuf += ch
          } else if (this.escBuf.length >= MAX_PENDING_ESCAPE) {
            out += this.escBuf
            this.escState = 'ground'
            this.escBuf = ''
            i--
          } else {
            this.escBuf += ch
          }
          break

        case 'osc_esc':
          if (code === 0x5c) {
            // ST terminator: ESC \
            this.escState = 'ground'
            this.escBuf = ''
          } else {
            // Prior ESC did not close the OSC; flush the unterminated prefix and reparse ESC.
            out += this.escBuf.slice(0, -1)
            this.escState = 'esc'
            this.escBuf = ESC
            i--
          }
          break
      }
    }

    return out
  }

  private normalizeCr(text: string): string {
    if (text === '') return ''
    if (!this.pendingCr && !text.includes('\r')) return text

    let out = ''
    let i = 0
    if (this.pendingCr) {
      this.pendingCr = false
      if (text.charCodeAt(0) === LF_CODE) {
        out += '\n'
        i = 1
      } else {
        out += '\r'
      }
    }

    let start = i
    for (; i < text.length; i++) {
      if (text.charCodeAt(i) !== CR_CODE) continue
      if (i + 1 < text.length) {
        if (text.charCodeAt(i + 1) === LF_CODE) {
          out += text.slice(start, i) + '\n'
          i++
          start = i + 1
        }
      } else {
        out += text.slice(start, i)
        this.pendingCr = true
        start = text.length
      }
    }
    if (start < text.length) out += text.slice(start)
    return out
  }
}

/** Strips ANSI CSI/OSC escape sequences and normalizes CRLF for sanitized transcript display. */
export function sanitizeTerminalText(raw: string): string {
  const sanitizer = new TerminalOutputSanitizer()
  return sanitizer.push(raw) + sanitizer.flush()
}

function decodeBase64(data: string): Uint8Array {
  return Uint8Array.from(Buffer.from(data, 'base64'))
}

export interface TerminalUpdateResult {
  state: V2TerminalState
  /** True when the authoritative output snapshot replaced existing text. */
  outputReplaced: boolean
}

export interface TerminalChunkResult {
  state: V2TerminalState
  /** Newly decoded, sanitized text appended by this chunk. */
  appended: string
}

/** Tracks ACP v2 agent-owned display terminals per session. */
export class V2TerminalTracker {
  private readonly sessions = new Map<string, Map<string, V2TerminalState>>()

  private sessionMap(sessionId: string): Map<string, V2TerminalState> {
    let map = this.sessions.get(sessionId)
    if (!map) {
      map = new Map()
      this.sessions.set(sessionId, map)
    }
    return map
  }

  private ensure(sessionId: string, terminalId: string, now: number): V2TerminalState {
    const map = this.sessionMap(sessionId)
    let state = map.get(terminalId)
    if (!state) {
      state = {
        terminalId,
        command: null,
        cwd: null,
        size: null,
        exitStatus: null,
        canCancel: false,
        startedAt: now,
        endedAt: null,
        text: '',
        truncated: false,
        toolCallIds: new Set(),
        meta: null,
        decoder: new TextDecoder('utf-8', { fatal: false }),
        sanitizer: new TerminalOutputSanitizer(),
      }
      map.set(terminalId, state)
    }
    return state
  }

  get(sessionId: string, terminalId: string): V2TerminalState | undefined {
    return this.sessions.get(sessionId)?.get(terminalId)
  }

  /** Associates a tool call with a terminal so output updates can mirror to its entry. */
  linkToolCall(
    sessionId: string,
    terminalId: string,
    toolCallId: string,
    now: number,
  ): V2TerminalState {
    const state = this.ensure(sessionId, terminalId, now)
    state.toolCallIds.add(toolCallId)
    return state
  }

  /** Applies a `terminal_update` upsert with three-state patch semantics. */
  applyUpdate(sessionId: string, update: acp.TerminalUpdate, now: number): TerminalUpdateResult {
    const state = this.ensure(sessionId, update.terminalId, now)
    if (update.command !== undefined) state.command = update.command
    if (update.cwd !== undefined) state.cwd = update.cwd
    if (update.size !== undefined) {
      state.size = update.size ? { cols: update.size.cols, rows: update.size.rows } : null
    }
    if (update.exitStatus !== undefined) {
      if (update.exitStatus === null) {
        state.exitStatus = null
        state.endedAt = null
      } else {
        state.exitStatus = {
          exitCode: update.exitStatus.exitCode ?? null,
          signal: update.exitStatus.signal ?? null,
        }
        state.endedAt ??= now
      }
    }
    if (update.capabilities !== undefined) {
      state.canCancel = update.capabilities?.cancel != null
    }
    state.meta = patchMeta(state.meta, update._meta)

    let outputReplaced = false
    if (update.output !== undefined) {
      outputReplaced = true
      state.decoder = new TextDecoder('utf-8', { fatal: false })
      state.sanitizer.reset()
      state.truncated = false
      if (update.output === null) {
        state.text = ''
      } else {
        const bytes = decodeBase64(update.output.data)
        const decoded = state.decoder.decode(bytes, { stream: true })
        this.setText(state, state.sanitizer.push(decoded))
      }
    }
    if (state.exitStatus !== null) {
      const trailing = state.sanitizer.push(state.decoder.decode()) + state.sanitizer.flush()
      if (trailing !== '') {
        this.setText(state, state.text + trailing)
        outputReplaced = true
      }
    }
    return { state, outputReplaced }
  }

  /** Decodes and appends an independent base64 `terminal_output_chunk`. */
  applyChunk(sessionId: string, chunk: acp.TerminalOutputChunk, now: number): TerminalChunkResult {
    const state = this.ensure(sessionId, chunk.terminalId, now)
    const bytes = decodeBase64(chunk.data)
    const appended = state.sanitizer.push(state.decoder.decode(bytes, { stream: true }))
    if (appended !== '') {
      this.setText(state, state.text + appended)
    }
    return { state, appended }
  }

  /** Reads the trailing output (at most `TASK_OUTPUT_BYTES`) for a background terminal task. */
  readTail(sessionId: string, terminalId: string): { output: string; truncated: boolean } | null {
    const state = this.get(sessionId, terminalId)
    if (!state) return null
    const buf = Buffer.from(state.text, 'utf8')
    if (buf.length <= TASK_OUTPUT_BYTES) {
      return { output: state.text, truncated: state.truncated }
    }
    const tail = buf.subarray(buf.length - TASK_OUTPUT_BYTES).toString('utf8')
    return { output: tail, truncated: true }
  }

  /** 按字节偏移分段读取 ACP v2 终端缓冲区的完整运行日志。 */
  readLogSlice(
    sessionId: string,
    terminalId: string,
    options?: TaskLogReadOptions,
  ): TaskLogResult | null {
    const state = this.get(sessionId, terminalId)
    if (!state) return null
    return sliceTextAsTaskLog(state.text, options, { truncatedPrefix: state.truncated })
  }

  /** Renders the current terminal state as a markdown fenced code block for tool cards. */
  formatMarkdown(state: V2TerminalState): string {
    const body = state.text.replace(/\n$/, '')
    if (body === '') return ''
    return `\`\`\`\n${body}\n\`\`\``
  }

  clearSession(sessionId: string): void {
    this.sessions.delete(sessionId)
  }

  clearAll(): void {
    this.sessions.clear()
  }

  private setText(state: V2TerminalState, text: string): void {
    if (text.length > TERMINAL_TEXT_LIMIT) {
      state.text = text.slice(text.length - TERMINAL_TEXT_LIMIT)
      state.truncated = true
    } else {
      state.text = text
    }
  }
}
