import { NextRequest, NextResponse } from 'next/server'
import { execSync } from 'child_process'
import { requireAdmin } from '@/lib/serverAuth'
import {
  maskCloudConfig,
  readCloudConfig,
  sanitizeCloudConfigInput,
  writeCloudConfig,
} from '@/lib/cloudConfig'

export const dynamic = 'force-dynamic'

export async function GET(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  return NextResponse.json(maskCloudConfig(readCloudConfig()))
}

export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const body = await request.json()
  const { _restart_agent, ...rawConfig } = body || {}
  const sanitized = sanitizeCloudConfigInput(rawConfig)
  if (sanitized.error || !sanitized.data) {
    return NextResponse.json({ error: sanitized.error || 'Invalid config' }, { status: 400 })
  }

  writeCloudConfig(sanitized.data)

  if (_restart_agent) {
    try {
      execSync(
        'supervisorctl -c /etc/supervisor/conf.d/supervisord.conf restart connector-agent',
        { timeout: 5000 }
      )
    } catch {
      // May fail outside container — non-fatal
    }
  }

  return NextResponse.json({ ok: true })
}

export async function PATCH(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const patch = await request.json()
  const sanitized = sanitizeCloudConfigInput(patch || {})
  if (sanitized.error || !sanitized.data) {
    return NextResponse.json({ error: sanitized.error || 'Invalid config' }, { status: 400 })
  }

  const existing = readCloudConfig()
  writeCloudConfig({ ...existing, ...sanitized.data })
  return NextResponse.json({ ok: true })
}
