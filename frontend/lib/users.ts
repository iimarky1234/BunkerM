import fs from 'fs'
import bcrypt from 'bcryptjs'
import { randomUUID } from 'crypto'
import type { UserWithHash } from '@/types'
import { USERS_FILE, atomicWriteFileSync, ensureDataDir } from '@/lib/dataDir'

// Recovery tokens expire after 15 minutes
const RECOVERY_TTL_MS = 15 * 60 * 1000
const BCRYPT_ROUNDS = 12

let writeQueue: Promise<unknown> = Promise.resolve()

export function withUsersLock<T>(fn: () => Promise<T> | T): Promise<T> {
  const next = writeQueue.then(fn, fn)
  writeQueue = next.then(
    () => undefined,
    () => undefined
  )
  return next
}

/** Normalize legacy records that pre-date the role/tokenVersion fields. */
function normalize(users: UserWithHash[]): UserWithHash[] {
  return users.map((u, i) => ({
    ...u,
    role: u.role || (i === 0 ? 'admin' : 'user'),
    tokenVersion: typeof u.tokenVersion === 'number' ? u.tokenVersion : 0,
  }))
}

export function readUsers(): UserWithHash[] {
  ensureDataDir()
  if (!fs.existsSync(USERS_FILE)) return []
  try {
    const content = fs.readFileSync(USERS_FILE, 'utf-8')
    const users = JSON.parse(content) as UserWithHash[]
    return normalize(users)
  } catch {
    return []
  }
}

/** True when no admin account has been created yet — first-run setup required. */
export function needsSetup(): boolean {
  return !readUsers().some((u) => u.role === 'admin')
}

export function writeUsers(users: UserWithHash[]): void {
  ensureDataDir()
  atomicWriteFileSync(USERS_FILE, JSON.stringify(users, null, 2), 0o600)
}

export function findUserByEmail(email: string): UserWithHash | undefined {
  const users = readUsers()
  return users.find((u) => u.email.toLowerCase() === email.toLowerCase())
}

export function findUserById(id: string): UserWithHash | undefined {
  return readUsers().find((u) => u.id === id)
}

/** Returns true if at least one admin account exists. */
export function hasAdmin(): boolean {
  return !needsSetup()
}

export async function createUser(data: {
  email: string
  password: string
  firstName: string
  lastName: string
  country?: string
  role?: 'admin' | 'user'
}): Promise<UserWithHash> {
  const passwordHash = await bcrypt.hash(data.password, BCRYPT_ROUNDS)
  return withUsersLock(() => {
    const users = readUsers()
    if (users.some((u) => u.email.toLowerCase() === data.email.toLowerCase())) {
      throw new Error('DUPLICATE_EMAIL')
    }
    const role = users.length === 0 ? 'admin' : data.role || 'user'
    const newUser: UserWithHash = {
      id: randomUUID(),
      email: data.email,
      passwordHash,
      firstName: data.firstName,
      lastName: data.lastName,
      ...(data.country ? { country: data.country } : {}),
      createdAt: new Date().toISOString(),
      role,
      tokenVersion: 0,
    }
    users.push(newUser)
    writeUsers(users)
    return newUser
  })
}

export async function updateUserPassword(userId: string, newPassword: string): Promise<UserWithHash | null> {
  const passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS)
  return withUsersLock(() => {
    const users = readUsers()
    const idx = users.findIndex((u) => u.id === userId)
    if (idx === -1) return null
    users[idx].passwordHash = passwordHash
    users[idx].tokenVersion = (users[idx].tokenVersion ?? 0) + 1
    writeUsers(users)
    return users[idx]
  })
}

export async function verifyPassword(plain: string, hash: string): Promise<boolean> {
  return bcrypt.compare(plain, hash)
}

export function stripHash(
  user: UserWithHash
): Omit<UserWithHash, 'passwordHash' | 'recoveryToken' | 'recoveryExpiry'> {
  const { passwordHash: _, recoveryToken: __, recoveryExpiry: ___, ...rest } = user
  return rest
}

// ── Recovery token helpers ────────────────────────────────────────────────────

export async function generateRecoveryToken(userId: string): Promise<string> {
  return withUsersLock(() => {
    const users = readUsers()
    const user = users.find((u) => u.id === userId)
    if (!user) throw new Error('User not found')

    const token = randomUUID()
    user.recoveryToken = token
    user.recoveryExpiry = new Date(Date.now() + RECOVERY_TTL_MS).toISOString()
    writeUsers(users)
    return token
  })
}

export async function consumeRecoveryToken(token: string): Promise<UserWithHash | null> {
  return withUsersLock(() => {
    const users = readUsers()
    const user = users.find((u) => u.recoveryToken === token)
    if (!user || !user.recoveryExpiry) return null
    if (new Date(user.recoveryExpiry) < new Date()) return null // expired

    delete user.recoveryToken
    delete user.recoveryExpiry
    writeUsers(users)
    return user
  })
}
