import { NextRequest, NextResponse } from 'next/server'
import { readFile } from 'fs/promises'
import path from 'path'
import { CLOUD_CONFIG_FILE, DATA_DIR } from '@/lib/dataDir'
import { requireAuth } from '@/lib/serverAuth'

export const dynamic = 'force-dynamic'

const STATUS_FILE = path.join(DATA_DIR, '.bunkerai_status.json')

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  let configured = !!process.env.BUNKERAI_API_KEY
  if (!configured) {
    try {
      const cfg = JSON.parse(await readFile(CLOUD_CONFIG_FILE, 'utf-8'))
      configured = !!cfg?.api_key
    } catch {
      // not configured
    }
  }

  if (!configured) {
    return NextResponse.json({ configured: false, connected: false })
  }

  try {
    const raw = await readFile(STATUS_FILE, 'utf-8')
    const status = JSON.parse(raw)
    return NextResponse.json({ configured: true, ...status })
  } catch {
    return NextResponse.json({ configured: true, connected: false })
  }
}
