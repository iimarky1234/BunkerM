import { NextRequest, NextResponse } from 'next/server'
import { requireAuth } from '@/lib/serverAuth'
import { readTailLines } from '@/lib/logReader'

export const dynamic = 'force-dynamic'

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const limitParam = Number(request.nextUrl.searchParams.get('limit') || '500')
  const logPath = process.env.BROKER_LOG_PATH || '/var/log/mosquitto/mosquitto.log'
  const logs = await readTailLines(logPath, Number.isFinite(limitParam) ? limitParam : 500)
  return NextResponse.json({ logs })
}
