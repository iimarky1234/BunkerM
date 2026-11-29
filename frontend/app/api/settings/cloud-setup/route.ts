import { NextRequest, NextResponse } from 'next/server'
import { existsSync, readFileSync } from 'fs'
import path from 'path'
import { execSync } from 'child_process'
import { DATA_DIR, USERS_FILE, atomicWriteFileSync } from '@/lib/dataDir'
import { requireAdmin } from '@/lib/serverAuth'
import { writeCloudConfig } from '@/lib/cloudConfig'

const ACTIVATION_FILE = path.join(DATA_DIR, 'activation.json')
const INSTANCE_FILE = path.join(DATA_DIR, 'instance_id')
const CLOUD_URL = process.env.BUNKERAI_CLOUD_URL ?? 'https://api.bunkerai.dev'

function readAdminProfile(): { email: string | null; country: string | null } {
  try {
    if (existsSync(USERS_FILE)) {
      const users = JSON.parse(readFileSync(USERS_FILE, 'utf-8'))
      const admin = Array.isArray(users)
        ? users.find((u: { role?: string }) => u.role === 'admin')
        : null
      return { email: admin?.email ?? null, country: admin?.country ?? null }
    }
  } catch {
    /* ignore */
  }
  return { email: null, country: null }
}

export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  let activationKey = ''
  let instanceId = ''
  try {
    if (existsSync(ACTIVATION_FILE)) {
      const data = JSON.parse(readFileSync(ACTIVATION_FILE, 'utf-8'))
      activationKey = data.key ?? ''
    }
    if (existsSync(INSTANCE_FILE)) {
      instanceId = readFileSync(INSTANCE_FILE, 'utf-8').trim()
    }
  } catch {
    // files may not exist yet
  }

  if (!activationKey && instanceId) {
    try {
      const activateRes = await fetch(`${CLOUD_URL}/activate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ instance_id: instanceId }),
      })
      if (activateRes.ok) {
        const data = await activateRes.json()
        activationKey = data.key ?? ''
        if (activationKey) {
          atomicWriteFileSync(ACTIVATION_FILE, JSON.stringify({ key: activationKey }), 0o600)
        }
      }
    } catch {
      // handled below
    }
  }

  if (!activationKey || !instanceId) {
    return NextResponse.json(
      {
        error:
          'Instance is not activated yet. Ensure the BunkerM container has internet access and try again.',
      },
      { status: 503 }
    )
  }

  const { email: adminEmail, country: adminCountry } = readAdminProfile()

  let tenantData: { tenant_id: string; api_key: string }
  try {
    const res = await fetch(`${CLOUD_URL}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        activation_key: activationKey,
        instance_id: instanceId,
        email: adminEmail,
        country: adminCountry,
      }),
    })

    if (res.status === 409) {
      return NextResponse.json(
        { error: 'EMAIL_ALREADY_REGISTERED', email: adminEmail },
        { status: 409 }
      )
    }
    if (!res.ok) {
      const text = await res.text()
      return NextResponse.json(
        { error: `Cloud registration failed (${res.status}): ${text}` },
        { status: 502 }
      )
    }

    tenantData = await res.json()
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err)
    return NextResponse.json({ error: `Could not reach BunkerAI Cloud: ${msg}` }, { status: 502 })
  }

  const ws_url = CLOUD_URL.replace(/^http/, 'ws') + '/connect'
  writeCloudConfig({
    cloud_url: CLOUD_URL,
    ws_url,
    api_key: tenantData.api_key,
    tenant_id: tenantData.tenant_id,
  })

  try {
    execSync(
      'supervisorctl -c /etc/supervisor/conf.d/supervisord.conf restart connector-agent',
      { timeout: 5000 }
    )
  } catch {
    // Non-fatal
  }

  return NextResponse.json({ ok: true })
}
