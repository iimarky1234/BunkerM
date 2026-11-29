import { SignJWT, jwtVerify } from 'jose'
import type { User } from '@/types'

const KNOWN_PLACEHOLDERS = new Set([
  'fallback-secret-change-in-production',
  'bunkerm-secret-please-change-in-production',
  'build-time-placeholder',
])

function getAuthSecretBytes(): Uint8Array {
  const raw = process.env.AUTH_SECRET?.trim() || ''
  if (process.env.NEXT_PHASE === 'phase-production-build') {
    return new TextEncoder().encode(raw || 'build-time-placeholder-only-for-static-build')
  }
  if (!raw || raw.length < 32 || KNOWN_PLACEHOLDERS.has(raw)) {
    throw new Error(
      'AUTH_SECRET must be set to a strong random secret (>= 32 chars) at runtime'
    )
  }
  return new TextEncoder().encode(raw)
}

const TOKEN_EXPIRY = '24h'
export const COOKIE_NAME = 'bunkerm_token'

export async function signToken(user: User): Promise<string> {
  return new SignJWT({
    id: user.id,
    email: user.email,
    firstName: user.firstName,
    lastName: user.lastName,
    role: user.role,
    tv: user.tokenVersion ?? 0,
  })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime(TOKEN_EXPIRY)
    .sign(getAuthSecretBytes())
}

export async function verifyToken(token: string): Promise<User | null> {
  try {
    const { payload } = await jwtVerify(token, getAuthSecretBytes())
    return {
      id: payload.id as string,
      email: payload.email as string,
      firstName: payload.firstName as string,
      lastName: payload.lastName as string,
      createdAt: (payload.createdAt as string) || new Date().toISOString(),
      role: payload.role === 'admin' ? 'admin' : 'user',
      tokenVersion: typeof payload.tv === 'number' ? payload.tv : 0,
    }
  } catch {
    return null
  }
}

export function cookieOptions(maxAge?: number) {
  // COOKIE_SECURE must be explicitly set to 'true' to enable the Secure flag.
  // Do NOT derive this from NODE_ENV — the Docker image sets NODE_ENV=production
  // even for plain-HTTP deployments, which causes browsers to silently drop the
  // cookie and break login on any remote server without HTTPS.
  const secure = process.env.COOKIE_SECURE === 'true'
  return {
    httpOnly: true,
    secure,
    sameSite: 'lax' as const,
    path: '/',
    maxAge: maxAge ?? 60 * 60 * 24, // 24h
  }
}

export function clearCookieOptions() {
  return cookieOptions(0)
}
