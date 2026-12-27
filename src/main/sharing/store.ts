// `published-artifacts.json`: the Cloudflare account main publishes with, its token encrypted, and
// the pages it has published, each with the target and account it lives in. Main owns the file;
// the renderer sees neither the token nor a path.

import { join } from 'node:path'
import { ARTIFACT_ID } from '@shared/artifacts'
import {
  ACCESS_CODE,
  CLOUDFLARE_ACCOUNT_ID,
  SHARE_ACCESS,
  type ShareAccess,
  type SharingTarget,
} from '@shared/sharing'
import {
  JsonFileWriter,
  quarantineFile,
  readJsonFile,
  type JsonFileFlushOptions,
} from '../json-file'
import { createLogger } from '../log'
import { holdUnread } from '../unread-files'
import type { UnansweredPublish } from './unanswered'

const log = createLogger('sharing')

const VERSION = 3
const MAX_PUBLISHED = 10_000
const MAX_DECLINED = 10_000
const MAX_PENDING_CLEANUPS = 10_000
const MAX_UNANSWERED = 1_000
const MAX_PAGES_BEFORE = 100_000
const PUBLISH_ID = /^[0-9a-f-]{36}$/
const MAX_TOKEN_CHARS = 16_384
const SUBDOMAIN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
export const CLOUDFLARE_WORKER = /^ob-[a-z2-7]{16}$/
/** A page's id at Kettu's sharing service: 10 lowercase base32 characters, or 20 for older pages. */
export const KETTU_PAGE = /^(?:[a-z2-7]{10}|[a-z2-7]{20})$/
/** A Kettu account's id as the account service gives it. */
export const KETTU_ACCOUNT = /^[A-Za-z0-9-]{1,64}$/
const MAX_URL_CHARS = 2_048
const MAX_EMAIL_CHARS = 320
const DIAGRAMS_DIGEST = /^[A-Za-z0-9._-]{1,128}$/

/**
 * A page's address as a target gave it: https, or http on a loopback name, which only a
 * development copy of the service gives.
 */
export function pageUrl(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length > MAX_URL_CHARS) return null
  const url = URL.parse(raw)
  if (!url || url.username || url.password) return null
  if (url.protocol === 'https:') return url.href
  const local = url.hostname === 'localhost' || url.hostname.endsWith('.localhost')
  return url.protocol === 'http:' && local ? url.href : null
}

/** Encrypts and decrypts the token; the asynchronous half of Electron's safeStorage in main. */
export interface TokenCipher {
  encrypt(plainText: string): Promise<string>
  decrypt(encrypted: string): Promise<string>
}

/** The account as the file keeps it: the token is the cipher's own text, never the token itself. */
export interface StoredAccount {
  accountId: string
  subdomain: string
  token: string
  /** The system stores the token without its encryption, as on Linux without a keyring. */
  plainText: boolean
}

/**
 * One published artifact: where it lives, what the target knows it by (Kettu's page id or the
 * Cloudflare Worker's name), the version it shows and the account it was published with.
 */
export interface PublishedPage {
  id: string
  target: SharingTarget
  ref: string
  url: string
  version: number
  publishedAt: number
  /** The Kettu account's id, or the Cloudflare account's. */
  accountId: string
  /** The Kettu account's email when it was published, to name it once another one signs in. */
  accountEmail: string | null
  /**
   * The Kettu account that owns the underlying artifact, when published to a non-Kettu target such
   * as Cloudflare; null or absent for purely local unowned artifacts (and redundant for `kettu`
   * pages, where `accountId` is the owning Kettu account).
   */
  ownerAccountId?: string | null
  /** As the service last said, kept to show it offline; public on Cloudflare. */
  access: ShareAccess
  /** The access code while the level is `code`. */
  code: string | null
  /** The widest level the page may have while a change to it is without an answer. */
  unconfirmed?: ShareAccess
  /**
   * Fingerprint of the embedded diagrams baked into this published copy. Absent when the
   * published artifact had no diagrams or was saved before fingerprint tracking.
   */
  diagramsDigest?: string
}

/**
 * The remote identity of a published page: the artifact it maps to, the target service, the
 * account it was published with, and the target's own page id or Worker name.
 */
export interface PublishedPageRef {
  id: string
  target: SharingTarget
  accountId: string
  ref: string
}

/** Whether two published page references name the exact same remote page for the same artifact. */
export function samePublishedPage(a: PublishedPageRef, b: PublishedPageRef): boolean {
  return a.id === b.id && a.target === b.target && a.accountId === b.accountId && a.ref === b.ref
}

/** Publishing to Kettu on its own, as the file keeps it. */
export interface AutoState {
  /** The switch in Settings › Sharing. */
  enabled: boolean
  /** The one-time notice before the first upload was answered. */
  confirmed: boolean
  /** The user turned the switch on; without it, on and unanswered is the earlier default. */
  chosen: boolean
  /** Artifacts made at or after this are published on their own; null while signed out. */
  since: number | null
  /** The Kettu account `since` is for. */
  accountId: string | null
  /** Artifacts the user unpublished: they stay unpublished until published by hand. */
  declined: string[]
}

/**
 * A Cloudflare Worker whose publish did not finish and whose rollback deletion has not yet been
 * confirmed. Persisted before the Worker script is written so crashes and rollback failures never
 * leave an untracked Worker behind.
 */
export interface PendingCleanup {
  target: 'cloudflare'
  ref: string
  accountId: string
  /** The artifact this Worker was allocated for, when known, so a retry can reuse it. */
  artifactId?: string
  createdAt: number
}

export interface SharingFile {
  version: 3
  account: StoredAccount | null
  published: PublishedPage[]
  /** Null in a file from before automatic publishing, which main then starts. */
  auto: AutoState | null
  /** Cloudflare Workers from incomplete publishes waiting to be deleted or reused on retry. */
  pendingCleanups?: PendingCleanup[]
  /** First publishes to Kettu under way or without an answer, at most one for an artifact. */
  unanswered?: UnansweredPublish[]
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseAccount(raw: unknown): StoredAccount | null {
  if (!isRecord(raw)) return null
  const { accountId, subdomain, token, plainText } = raw
  if (typeof accountId !== 'string' || !CLOUDFLARE_ACCOUNT_ID.test(accountId)) return null
  if (typeof subdomain !== 'string' || !SUBDOMAIN.test(subdomain)) return null
  if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_CHARS) return null
  if (typeof plainText !== 'boolean') return null
  return { accountId, subdomain, token, plainText }
}

function parseAuto(raw: unknown): AutoState | null | undefined {
  if (raw === null) return null
  if (!isRecord(raw)) return undefined
  const { enabled, confirmed, since, accountId, declined } = raw
  if (typeof enabled !== 'boolean' || typeof confirmed !== 'boolean') return undefined
  if (since !== null && (!Number.isFinite(since) || (since as number) < 0)) return undefined
  if (accountId !== null && (typeof accountId !== 'string' || !KETTU_ACCOUNT.test(accountId))) {
    return undefined
  }
  if (!Array.isArray(declined) || declined.length > MAX_DECLINED) return undefined
  if (!declined.every((id) => typeof id === 'string' && ARTIFACT_ID.test(id))) return undefined
  return {
    enabled,
    confirmed,
    chosen: raw.chosen === true,
    since: since as number | null,
    accountId: accountId as string | null,
    declined: [...new Set(declined as string[])],
  }
}

/** A page of the file at `version`: those of version 1 were all published to Cloudflare. */
function parsePage(raw: unknown, version: 1 | 2 | 3): PublishedPage | null {
  if (!isRecord(raw)) return null
  const { id, url: rawUrl, publishedAt, accountId } = raw
  const target = version === 1 ? 'cloudflare' : raw.target
  const ref = version === 1 ? raw.worker : raw.ref
  const accountEmail = version === 1 ? null : raw.accountEmail
  if (typeof id !== 'string' || !ARTIFACT_ID.test(id)) return null
  const url = pageUrl(rawUrl)
  if (url === null) return null
  if (!Number.isSafeInteger(raw.version) || (raw.version as number) < 1) return null
  if (!Number.isSafeInteger(publishedAt) || (publishedAt as number) < 0) return null
  if (typeof accountId !== 'string' || typeof ref !== 'string') return null
  if (target === 'cloudflare') {
    // Cloudflare's addresses are always https.
    if (!CLOUDFLARE_WORKER.test(ref) || !CLOUDFLARE_ACCOUNT_ID.test(accountId)) return null
    if (!url.startsWith('https://') || accountEmail !== null) return null
  } else if (target === 'kettu') {
    if (!KETTU_PAGE.test(ref) || !KETTU_ACCOUNT.test(accountId)) return null
    if (
      accountEmail !== null &&
      (typeof accountEmail !== 'string' || accountEmail.length > MAX_EMAIL_CHARS)
    ) {
      return null
    }
  } else {
    return null
  }
  // Entries from before levels have none, and were public.
  const access = raw.access === undefined ? 'public' : raw.access
  const code = raw.code === undefined ? null : raw.code
  if (!SHARE_ACCESS.includes(access as ShareAccess)) return null
  if (code !== null && (typeof code !== 'string' || !ACCESS_CODE.test(code))) return null
  if ((access === 'code') !== (code !== null)) return null
  if (target === 'cloudflare' && access !== 'public') return null
  let ownerAccountId: string | undefined
  if (raw.ownerAccountId !== undefined && raw.ownerAccountId !== null) {
    if (typeof raw.ownerAccountId !== 'string' || !KETTU_ACCOUNT.test(raw.ownerAccountId)) {
      return null
    }
    ownerAccountId = raw.ownerAccountId
  }
  // Only a hint for "a diagram changed": a bad one is dropped, never the page's record with it.
  const diagramsDigest =
    typeof raw.diagramsDigest === 'string' && DIAGRAMS_DIGEST.test(raw.diagramsDigest)
      ? raw.diagramsDigest
      : undefined
  return {
    id,
    target,
    ref,
    url,
    version: raw.version as number,
    publishedAt: publishedAt as number,
    accountId,
    accountEmail: accountEmail as string | null,
    ...(ownerAccountId ? { ownerAccountId } : {}),
    access: access as ShareAccess,
    code: code as string | null,
    ...(target === 'kettu' && SHARE_ACCESS.includes(raw.unconfirmed as ShareAccess)
      ? { unconfirmed: raw.unconfirmed as ShareAccess }
      : {}),
    ...(diagramsDigest ? { diagramsDigest } : {}),
  }
}

function parsePendingCleanup(raw: unknown): PendingCleanup | null {
  if (!isRecord(raw)) return null
  const { target, ref, accountId, artifactId, createdAt } = raw
  if (target !== 'cloudflare') return null
  if (typeof ref !== 'string' || !CLOUDFLARE_WORKER.test(ref)) return null
  if (typeof accountId !== 'string' || !CLOUDFLARE_ACCOUNT_ID.test(accountId)) return null
  if (
    artifactId !== undefined &&
    (typeof artifactId !== 'string' || !ARTIFACT_ID.test(artifactId))
  ) {
    return null
  }
  if (!Number.isSafeInteger(createdAt) || (createdAt as number) < 0) return null
  return {
    target,
    ref,
    accountId,
    ...(artifactId !== undefined ? { artifactId } : {}),
    createdAt: createdAt as number,
  }
}

function parseUnanswered(raw: unknown): UnansweredPublish | null {
  if (!isRecord(raw)) return null
  const { id, publishId, accountId, accountEmail, version, sentAt, access, bytes, before } = raw
  if (typeof id !== 'string' || !ARTIFACT_ID.test(id)) return null
  if (typeof publishId !== 'string' || !PUBLISH_ID.test(publishId)) return null
  if (typeof accountId !== 'string' || !KETTU_ACCOUNT.test(accountId)) return null
  if (
    accountEmail !== null &&
    (typeof accountEmail !== 'string' || accountEmail.length > MAX_EMAIL_CHARS)
  ) {
    return null
  }
  if (!Number.isSafeInteger(version) || (version as number) < 1) return null
  if (!Number.isSafeInteger(sentAt) || (sentAt as number) < 0) return null
  if (!SHARE_ACCESS.includes(access as ShareAccess)) return null
  if (!Number.isSafeInteger(bytes) || (bytes as number) < 0) return null
  const known =
    Array.isArray(before) &&
    before.length <= MAX_PAGES_BEFORE &&
    before.every((ref) => typeof ref === 'string' && KETTU_PAGE.test(ref))
  const diagramsDigest =
    typeof raw.diagramsDigest === 'string' && DIAGRAMS_DIGEST.test(raw.diagramsDigest)
      ? raw.diagramsDigest
      : undefined
  return {
    id,
    publishId,
    accountId,
    accountEmail,
    version: version as number,
    sentAt: sentAt as number,
    access: access as ShareAccess,
    bytes: bytes as number,
    before: known ? (before as string[]) : null,
    ...(raw.unmatched === true ? { unmatched: true as const } : {}),
    ...(diagramsDigest ? { diagramsDigest } : {}),
  }
}

/** The file as main keeps it, from version 1, 2 or 3; null for anything else. */
export function parseSharingFile(raw: unknown): SharingFile | null {
  if (!isRecord(raw) || (raw.version !== 1 && raw.version !== 2 && raw.version !== VERSION)) {
    return null
  }
  const fileVersion = raw.version
  const account = raw.account === null ? null : parseAccount(raw.account)
  if (raw.account !== null && account === null) return null
  if (!Array.isArray(raw.published) || raw.published.length > MAX_PUBLISHED) return null
  const published: PublishedPage[] = []
  const ids = new Set<string>()
  for (const value of raw.published) {
    const page = parsePage(value, fileVersion)
    // One page per artifact: a duplicate would let one overwrite the other's entry.
    if (!page || ids.has(page.id)) return null
    ids.add(page.id)
    published.push(page)
  }
  // Files from before automatic publishing have no state for it.
  const auto = fileVersion === VERSION ? parseAuto(raw.auto) : null
  if (auto === undefined) return null
  const pendingCleanups: PendingCleanup[] = []
  if (fileVersion === VERSION && raw.pendingCleanups !== undefined) {
    if (!Array.isArray(raw.pendingCleanups) || raw.pendingCleanups.length > MAX_PENDING_CLEANUPS) {
      return null
    }
    const publishedCloudflare = new Set(
      published
        .filter((page) => page.target === 'cloudflare')
        .map((page) => `${page.accountId}:${page.ref}`),
    )
    const seen = new Set<string>()
    for (const value of raw.pendingCleanups) {
      const entry = parsePendingCleanup(value)
      if (!entry) return null
      const key = `${entry.accountId}:${entry.ref}`
      if (publishedCloudflare.has(key) || seen.has(key)) continue
      seen.add(key)
      pendingCleanups.push(entry)
    }
  }
  const unanswered: UnansweredPublish[] = []
  if (Array.isArray(raw.unanswered)) {
    for (const value of raw.unanswered.slice(0, MAX_UNANSWERED)) {
      const entry = parseUnanswered(value)
      // One that cannot be read says nothing, and is no reason to lose the pages that can.
      if (!entry || ids.has(entry.id)) continue
      ids.add(entry.id)
      unanswered.push(entry)
    }
  }
  return {
    version: VERSION,
    account,
    published,
    auto,
    ...(pendingCleanups.length > 0 ? { pendingCleanups } : {}),
    ...(unanswered.length > 0 ? { unanswered } : {}),
  }
}

function mergeAuto(disk: AutoState | null, held: AutoState | null | undefined): AutoState | null {
  if (held === undefined) return disk
  if (held === null || disk === null) return held
  const declined = [...new Set([...disk.declined, ...held.declined])].slice(-MAX_DECLINED)
  return { ...held, declined }
}

function mergePublished(
  disk: readonly PublishedPage[],
  held: readonly PublishedPage[] | undefined,
  forgotten: readonly PublishedPageRef[],
): PublishedPage[] {
  if (held === undefined && forgotten.length === 0) return [...disk]
  const byId = new Map<string, PublishedPage>()
  for (const page of disk) {
    if (forgotten.some((ref) => samePublishedPage(page, ref))) continue
    byId.set(page.id, page)
  }
  for (const page of held ?? []) {
    byId.set(page.id, page)
  }
  return [...byId.values()].slice(-MAX_PUBLISHED)
}

function mergePendingCleanups(
  disk: readonly PendingCleanup[] | undefined,
  held: readonly PendingCleanup[] | undefined,
  removed: ReadonlySet<string>,
  published: readonly PublishedPage[],
): PendingCleanup[] | undefined {
  const publishedCloudflare = new Set(
    published
      .filter((page) => page.target === 'cloudflare')
      .map((page) => `${page.accountId}:${page.ref}`),
  )
  const byKey = new Map<string, PendingCleanup>()
  for (const entry of disk ?? []) {
    const key = `${entry.accountId}:${entry.ref}`
    if (removed.has(key) || publishedCloudflare.has(key)) continue
    byKey.set(key, entry)
  }
  for (const entry of held ?? []) {
    const key = `${entry.accountId}:${entry.ref}`
    if (publishedCloudflare.has(key)) continue
    byKey.set(key, entry)
  }
  const merged = [...byKey.values()].slice(-MAX_PENDING_CLEANUPS)
  return merged.length > 0 ? merged : undefined
}

function mergeUnanswered(
  disk: readonly UnansweredPublish[] | undefined,
  held: readonly UnansweredPublish[] | undefined,
  dropped: ReadonlySet<string>,
  published: readonly PublishedPage[],
): UnansweredPublish[] | undefined {
  const publishedIds = new Set(published.map((page) => page.id))
  const byId = new Map<string, UnansweredPublish>()
  for (const entry of disk ?? []) {
    if (dropped.has(entry.publishId) || publishedIds.has(entry.id)) continue
    byId.set(entry.id, entry)
  }
  for (const entry of held ?? []) {
    if (publishedIds.has(entry.id)) continue
    byId.set(entry.id, entry)
  }
  const merged = [...byId.values()].slice(-MAX_UNANSWERED)
  return merged.length > 0 ? merged : undefined
}

/**
 * Owns `published-artifacts.json`. The token is encrypted before it reaches the file and decrypted
 * only when main needs it for a request.
 */
class SharingWriter extends JsonFileWriter {
  private onRelease: (() => void) | null = null

  setOnRelease(callback: () => void): void {
    this.onRelease = callback
  }

  override release(): void {
    super.release()
    const callback = this.onRelease
    this.onRelease = null
    callback?.()
  }
}

export class SharingStore {
  private held = false
  private heldUpdates: Partial<SharingFile> = {}
  private heldForgotten: PublishedPageRef[] = []
  private heldRemovedCleanups = new Set<string>()
  private heldDroppedUnanswered = new Set<string>()

  private constructor(
    private state: SharingFile,
    private readonly cipher: TokenCipher,
    private readonly writer: SharingWriter,
  ) {}

  static async load(userDataPath: string, cipher: TokenCipher): Promise<SharingStore> {
    const path = join(userDataPath, 'published-artifacts.json')
    const empty: SharingFile = { version: VERSION, account: null, published: [], auto: null }
    const read = await readJsonFile(path)
    let state = empty
    if (read.kind === 'ok') state = parseSharingFile(read.value) ?? empty
    if (read.kind === 'unreadable' || (read.kind === 'ok' && state === empty)) {
      log.warn(
        `published-artifacts.json is invalid${read.kind === 'unreadable' ? `: ${read.reason}` : ''}`,
      )
      try {
        log.warn(`Moved the invalid file to ${await quarantineFile(path)}`)
      } catch (error) {
        log.error('Could not move the invalid published-artifacts.json aside', error)
      }
    }
    const writer = new SharingWriter(path, log)
    const store = new SharingStore(state, cipher, writer)
    if (read.kind === 'failed') {
      store.held = true
      writer.setOnRelease(() => store.releaseHeld())
      holdUnread(path, read.reason, {
        writer,
        log,
        take: (value) => {
          store.mergeReloaded(value)
        },
      })
    }
    return store
  }

  account(): StoredAccount | null {
    return this.state.account
  }

  /** The token in the clear, or null without an account; only main's network calls see it. */
  async token(): Promise<string | null> {
    const account = this.state.account
    return account ? this.cipher.decrypt(account.token) : null
  }

  /** Keeps an account whose token and subdomain the caller has already checked. */
  async connect(
    accountId: string,
    subdomain: string,
    token: string,
    plainText: boolean,
  ): Promise<void> {
    const encrypted = await this.cipher.encrypt(token)
    const account: StoredAccount = { accountId, subdomain, token: encrypted, plainText }
    this.state = { ...this.state, account }
    if (this.held) this.heldUpdates = { ...this.heldUpdates, account }
    this.save()
  }

  /** Forgets the account; the pages it published stay where they are. */
  removeAccount(): void {
    if (!this.state.account) return
    this.state = { ...this.state, account: null }
    if (this.held) this.heldUpdates = { ...this.heldUpdates, account: null }
    this.save()
  }

  published(): readonly PublishedPage[] {
    return this.state.published
  }

  auto(): AutoState | null {
    return this.state.auto
  }

  setAuto(auto: AutoState): void {
    this.state = { ...this.state, auto }
    if (this.held) this.heldUpdates = { ...this.heldUpdates, auto }
    this.save()
  }

  page(id: string): PublishedPage | undefined {
    return this.state.published.find((page) => page.id === id)
  }

  pendingCleanups(): readonly PendingCleanup[] {
    return this.state.pendingCleanups ?? []
  }

  /** Finds a pending Cloudflare Worker allocated for `artifactId` under `accountId`, if any. */
  pendingCleanupFor(
    accountId: string,
    artifactId: string,
    exclude?: ReadonlySet<string>,
  ): PendingCleanup | undefined {
    return this.pendingCleanups().find(
      (entry) =>
        entry.accountId === accountId &&
        entry.artifactId === artifactId &&
        !exclude?.has(entry.ref),
    )
  }

  /** Records a Cloudflare Worker awaiting cleanup or retry; replaces an existing entry for the same ref. */
  addPendingCleanup(entry: PendingCleanup): void {
    const rest = this.pendingCleanups().filter(
      (item) => !(item.accountId === entry.accountId && item.ref === entry.ref),
    )
    const pendingCleanups = [...rest, entry]
    this.state = { ...this.state, pendingCleanups }
    if (this.held) {
      this.heldRemovedCleanups.delete(`${entry.accountId}:${entry.ref}`)
      this.heldUpdates = { ...this.heldUpdates, pendingCleanups }
    }
    this.save()
  }

  /** Removes a Cloudflare Worker once confirmed deleted or promoted to a published page. */
  removePendingCleanup(accountId: string, ref: string): void {
    const existing = this.pendingCleanups()
    const next = existing.filter((item) => !(item.accountId === accountId && item.ref === ref))
    if (next.length === existing.length) return
    const pendingCleanups = next.length > 0 ? next : undefined
    this.state = { ...this.state, pendingCleanups }
    if (this.held) {
      this.heldRemovedCleanups.add(`${accountId}:${ref}`)
      this.heldUpdates = { ...this.heldUpdates, pendingCleanups }
    }
    this.save()
  }

  unanswered(): readonly UnansweredPublish[] {
    return this.state.unanswered ?? []
  }

  /** Keeps a first publish that is about to be sent, in place of an earlier one of its artifact. */
  setUnanswered(entry: UnansweredPublish): void {
    const rest = this.unanswered().filter((item) => item.id !== entry.id)
    const unanswered = [...rest, entry]
    this.state = { ...this.state, unanswered }
    if (this.held) {
      this.heldDroppedUnanswered.delete(entry.publishId)
      this.heldUpdates = { ...this.heldUpdates, unanswered }
    }
    this.save()
  }

  /** What became of an artifact's first publish is known, unless a later one took its place. */
  dropUnanswered(publishId: string): void {
    const rest = this.unanswered().filter((item) => item.publishId !== publishId)
    if (rest.length === this.unanswered().length) return
    const unanswered = rest.length > 0 ? rest : undefined
    this.state = { ...this.state, unanswered }
    if (this.held) {
      this.heldDroppedUnanswered.add(publishId)
      this.heldUpdates = { ...this.heldUpdates, unanswered }
    }
    this.save()
  }

  /** Adds a page, or replaces the entry of the same artifact. */
  put(page: PublishedPage): void {
    const published = [...this.state.published.filter((entry) => entry.id !== page.id), page]
    const existingPending = this.state.pendingCleanups ?? []
    const nextPending =
      page.target === 'cloudflare'
        ? existingPending.filter(
            (item) => !(item.accountId === page.accountId && item.ref === page.ref),
          )
        : existingPending
    // Its page is known now.
    const nextUnanswered = this.unanswered().filter((entry) => entry.id !== page.id)
    const pendingCleanups = nextPending.length > 0 ? nextPending : undefined
    const unanswered = nextUnanswered.length > 0 ? nextUnanswered : undefined
    this.state = {
      ...this.state,
      published,
      pendingCleanups,
      unanswered,
    }
    if (this.held) {
      this.heldForgotten = this.heldForgotten.filter((ref) => ref.id !== page.id)
      const updates: Partial<SharingFile> = { ...this.heldUpdates, published }
      if (page.target === 'cloudflare') {
        this.heldRemovedCleanups.add(`${page.accountId}:${page.ref}`)
        if ('pendingCleanups' in this.heldUpdates) updates.pendingCleanups = pendingCleanups
      }
      if ('unanswered' in this.heldUpdates) updates.unanswered = unanswered
      this.heldUpdates = updates
    }
    this.save()
  }

  /**
   * Updates the stored entry for `expected.id` only if it still matches `expected`'s target,
   * account and ref, so a stale response never overwrites a replacement page.
   */
  updatePage(
    expected: PublishedPageRef,
    update: (current: PublishedPage) => PublishedPage,
  ): boolean {
    const current = this.page(expected.id)
    if (!current || !samePublishedPage(current, expected)) return false
    const next = update(current)
    if (!samePublishedPage(next, expected)) {
      throw new Error(`Published page update must preserve target identity for ${expected.id}`)
    }
    this.put(next)
    return true
  }

  /**
   * Forgets a published page only if the stored entry for `expected.id` still matches its target,
   * account and ref, so a stale response never deletes a replacement page.
   */
  forget(expected: PublishedPageRef): boolean {
    const current = this.page(expected.id)
    if (!current || !samePublishedPage(current, expected)) return false
    const published = this.state.published.filter((page) => page.id !== expected.id)
    this.state = { ...this.state, published }
    if (this.held) {
      this.heldForgotten.push(expected)
      this.heldUpdates = { ...this.heldUpdates, published }
    }
    this.save()
    return true
  }

  flush(options?: JsonFileFlushOptions): Promise<void> {
    return this.writer.flush(options)
  }

  private mergeReloaded(value: unknown): void {
    const disk = parseSharingFile(value)
    if (!disk) return
    const published = mergePublished(disk.published, this.heldUpdates.published, this.heldForgotten)
    const pendingCleanups = mergePendingCleanups(
      disk.pendingCleanups,
      this.heldUpdates.pendingCleanups,
      this.heldRemovedCleanups,
      published,
    )
    const unanswered = mergeUnanswered(
      disk.unanswered,
      this.heldUpdates.unanswered,
      this.heldDroppedUnanswered,
      published,
    )
    this.state = {
      version: VERSION,
      account: this.heldUpdates.account !== undefined ? this.heldUpdates.account : disk.account,
      published,
      auto: mergeAuto(disk.auto, this.heldUpdates.auto),
      ...(pendingCleanups ? { pendingCleanups } : {}),
      ...(unanswered ? { unanswered } : {}),
    }
  }

  private releaseHeld(): void {
    const hasHeldUpdates =
      Object.keys(this.heldUpdates).length > 0 ||
      this.heldForgotten.length > 0 ||
      this.heldRemovedCleanups.size > 0 ||
      this.heldDroppedUnanswered.size > 0
    this.held = false
    this.heldUpdates = {}
    this.heldForgotten = []
    this.heldRemovedCleanups.clear()
    this.heldDroppedUnanswered.clear()
    if (hasHeldUpdates) {
      this.save()
    }
  }

  private save(): void {
    this.writer.schedule(this.state)
  }
}

/** The pages of a target and account whose artifact the host no longer has, to take down. */
export function pagesToUnpublish(
  pages: readonly PublishedPage[],
  artifactIds: ReadonlySet<string>,
  target: SharingTarget,
  accountId: string,
): PublishedPage[] {
  return pages.filter(
    (page) => page.target === target && page.accountId === accountId && !artifactIds.has(page.id),
  )
}

/** The pages of a target and account the target no longer has, which main forgets. */
export function pagesToForget(
  pages: readonly PublishedPage[],
  refs: ReadonlySet<string>,
  target: SharingTarget,
  accountId: string,
): PublishedPage[] {
  return pages.filter(
    (page) => page.target === target && page.accountId === accountId && !refs.has(page.ref),
  )
}
