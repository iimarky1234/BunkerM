import { NextRequest, NextResponse } from 'next/server'
import { findUserByEmail, generateRecoveryToken } from '@/lib/users'
import { CLOUD_CONFIG_FILE } from '@/lib/dataDir'
import { checkRateLimit, getClientIp } from '@/lib/rateLimit'
import { readFileSync } from 'fs'

function readConfig() {
  try {
    return JSON.parse(readFileSync(CLOUD_CONFIG_FILE, 'utf-8'))
  } catch {
    return {}
  }
}

async function tryTelegramNotify(resetUrl: string): Promise<boolean> {
  const config = readConfig()
  if (!config.cloud_url || !config.api_key) return false

  try {
    const resp = await fetch(`${config.cloud_url}/tenant/notify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': config.api_key,
      },
      body: JSON.stringify({
        text: `BunkerM password reset requested.\n\nClick the link below to set a new password (valid 15 minutes):\n${resetUrl}`,
      }),
    })
    return resp.ok
  } catch {
    return false
  }
}

export async function POST(request: NextRequest) {
  const ip = getClientIp(request.headers)
  const rl = checkRateLimit('forgot-password', ip, 5, 60_000)
  if (!rl.allowed) {
    return NextResponse.json(
      { error: 'Too many requests. Please try again later.' },
      { status: 429, headers: { 'Retry-After': String(rl.retryAfterSec) } }
    )
  }

  let email = ''
  try {
    const body = await request.json()
    email = typeof body?.email === 'string' ? body.email.trim() : ''
  } catch {
    return NextResponse.json({ error: 'Invalid request body' }, { status: 400 })
  }

  if (!email) {
    return NextResponse.json({ error: 'Email is required' }, { status: 400 })
  }

  const user = findUserByEmail(email)
  if (user) {
    const token = await generateRecoveryToken(user.id)
    const baseUrl = (process.env.FRONTEND_URL || 'http://localhost:2000').replace(/\/+$/, '')
    const resetUrl = `${baseUrl}/reset-password?token=${token}`

    const sentViaConnector = await tryTelegramNotify(resetUrl)
    if (!sentViaConnector) {
      // Never return recovery tokens in HTTP responses; log to container stdout for local admin access.
      console.info(
        `[BunkerM Password Recovery] One-time reset link for ${user.email} (valid 15m): ${resetUrl}`
      )
    }
  }

  return NextResponse.json({
    ok: true,
    message:
      'If an account with that email exists, recovery instructions have been sent via Telegram or logged to the server console.',
  })
}
