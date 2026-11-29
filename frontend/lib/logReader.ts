import { open, stat } from 'fs/promises'

const MAX_READ_BYTES = 512 * 1024 // read at most the last 512 KB of a log file

export async function readTailLines(filePath: string, limit = 500): Promise<string[]> {
  const safeLimit = Math.min(Math.max(1, limit), 2000)
  try {
    const info = await stat(filePath)
    if (info.size === 0) return []
    const bytesToRead = Math.min(info.size, MAX_READ_BYTES)
    const startOffset = info.size - bytesToRead
    const fh = await open(filePath, 'r')
    try {
      const buf = Buffer.alloc(bytesToRead)
      await fh.read(buf, 0, bytesToRead, startOffset)
      const text = buf.toString('utf-8')
      const lines = text.split(/\r?\n/)
      // Drop partial first line if we started mid-file
      if (startOffset > 0 && lines.length > 0) {
        lines.shift()
      }
      const nonEmpty = lines.filter((l) => l.length > 0)
      return nonEmpty.slice(-safeLimit)
    } finally {
      await fh.close()
    }
  } catch {
    return []
  }
}
