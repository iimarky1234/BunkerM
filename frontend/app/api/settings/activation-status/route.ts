import { NextRequest, NextResponse } from 'next/server'
import { getApiKey } from '@/lib/apiKey'
import { readCloudConfig } from '@/lib/cloudConfig'
import { requireAuth } from '@/lib/serverAuth'

export const dynamic = 'force-dynamic'

const AGENT_API = 'http://127.0.0.1:1006'

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const config = readCloudConfig()
  if (config.api_key) {
    return NextResponse.json({ activated: true, instance_id: null })
  }

  const apiKey = getApiKey()
  if (!apiKey) {
    return NextResponse.json({ activated: false, instance_id: null })
  }

  try {
    const resp = await fetch(`${AGENT_API}/activation-status`, {
      headers: { 'x-api-key': apiKey },
    })
    const data = await resp.json()
    return NextResponse.json(data)
  } catch {
    return NextResponse.json({ activated: false, instance_id: null })
  }
}
