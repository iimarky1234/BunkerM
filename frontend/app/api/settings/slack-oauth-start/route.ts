import { NextRequest, NextResponse } from 'next/server'
import { requireAdmin } from '@/lib/serverAuth'
import { isValidCloudUrl, readCloudConfig } from '@/lib/cloudConfig'

export const dynamic = 'force-dynamic'

export async function GET(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const config = readCloudConfig()
  const cloud_url = typeof config.cloud_url === 'string' ? config.cloud_url : ''
  const tenant_id = typeof config.tenant_id === 'string' ? config.tenant_id : ''

  if (!cloud_url || !tenant_id || !isValidCloudUrl(cloud_url)) {
    return NextResponse.json({ error: 'BunkerAI Cloud not configured' }, { status: 503 })
  }

  const defaultReturnTo = process.env.FRONTEND_URL || 'http://localhost:2000'
  const rawReturnTo = request.nextUrl.searchParams.get('return_to') || defaultReturnTo
  let safeReturnTo = defaultReturnTo
  try {
    const parsedReturn = new URL(rawReturnTo, defaultReturnTo)
    const allowedOrigin = new URL(defaultReturnTo).origin
    if (
      rawReturnTo.startsWith('/') ||
      parsedReturn.origin === allowedOrigin ||
      parsedReturn.origin === request.nextUrl.origin
    ) {
      safeReturnTo = parsedReturn.toString()
    }
  } catch {
    // keep defaultReturnTo
  }

  try {
    const res = await fetch(
      `${cloud_url}/oauth/slack/url?tenant_id=${encodeURIComponent(tenant_id)}&return_to=${encodeURIComponent(safeReturnTo)}`
    )
    const data = await res.json()
    if (!res.ok) {
      return NextResponse.json({ error: data.detail ?? 'Cloud error' }, { status: res.status })
    }
    if (typeof data.url !== 'string' || !data.url.startsWith('https://slack.com/oauth/')) {
      return NextResponse.json({ error: 'Invalid Slack OAuth redirect URL' }, { status: 502 })
    }
    return NextResponse.redirect(data.url)
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err)
    return NextResponse.json({ error: `Cloud unreachable: ${msg}` }, { status: 502 })
  }
}
