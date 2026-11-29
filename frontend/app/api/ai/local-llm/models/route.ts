import { NextRequest, NextResponse } from 'next/server'
import { getApiKey } from '@/lib/apiKey'
import { requireAuth } from '@/lib/serverAuth'

export const dynamic = 'force-dynamic'

const AGENT_API = 'http://127.0.0.1:1006'

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const apiKey = getApiKey()
  if (!apiKey) {
    return NextResponse.json({ models: [], error: 'API key not configured' }, { status: 503 })
  }

  try {
    const resp = await fetch(`${AGENT_API}/local-llm/models`, {
      headers: { 'x-api-key': apiKey },
    })
    const data = await resp.json()
    return NextResponse.json(data, { status: resp.status })
  } catch {
    return NextResponse.json(
      { models: [], error: 'Agent service unreachable' },
      { status: 502 }
    )
  }
}
