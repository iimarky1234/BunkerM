import { NextRequest, NextResponse } from 'next/server'
import { requireAdmin } from '@/lib/serverAuth'
import { readCloudConfig, writeCloudConfig } from '@/lib/cloudConfig'

/** Called by the UI after a successful Slack OAuth redirect to persist the connected status. */
export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const config = readCloudConfig()
  config.slack_connected = 'true'
  writeCloudConfig(config)
  return NextResponse.json({ ok: true })
}
