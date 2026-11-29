/**
 * Save a BunkerAI API key returned from login and restart the connector-agent.
 * Called after successful email+password login when a duplicate email is detected.
 */
import { NextRequest, NextResponse } from 'next/server'
import { execSync } from 'child_process'
import { requireAdmin } from '@/lib/serverAuth'
import { isValidCloudUrl, writeCloudConfig } from '@/lib/cloudConfig'

export const dynamic = 'force-dynamic'

const CLOUD_URL = process.env.BUNKERAI_CLOUD_URL ?? 'https://api.bunkerai.dev'

export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  if (!isValidCloudUrl(CLOUD_URL)) {
    return NextResponse.json({ error: 'Invalid cloud URL configuration' }, { status: 500 })
  }

  const { api_key, tenant_id } = await request.json()
  if (!api_key || !tenant_id) {
    return NextResponse.json({ error: 'api_key and tenant_id are required' }, { status: 400 })
  }

  const ws_url = CLOUD_URL.replace(/^http/, 'ws') + '/connect'
  const config = { cloud_url: CLOUD_URL, ws_url, api_key, tenant_id }

  try {
    writeCloudConfig(config)
  } catch (e) {
    return NextResponse.json({ error: `Could not save config: ${e}` }, { status: 500 })
  }

  try {
    execSync(
      'supervisorctl -c /etc/supervisor/conf.d/supervisord.conf restart connector-agent',
      { timeout: 5000 }
    )
  } catch {
    /* non-fatal */
  }

  return NextResponse.json({ ok: true })
}
