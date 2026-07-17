import { NextRequest, NextResponse } from 'next/server';
import { getDb, uuid } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';

interface MutedDeviceRow {
  id: string;
  device_id: string;
  created_at: string;
}

/** POST /api/admin/mute-device — 禁言/解禁设备 */
export async function POST(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    if (!isAdmin(session.user)) {
      return NextResponse.json({ error: '权限不足' }, { status: 403 });
    }

    const { deviceId, muted } = await request.json() as { deviceId: string; muted: boolean };
    if (!deviceId) {
      return NextResponse.json({ error: '缺少设备ID' }, { status: 400 });
    }

    const db = getDb();

    if (muted) {
      // 禁言设备
      try {
        db.prepare('INSERT INTO muted_devices (id, device_id) VALUES (?, ?)').run(uuid(), deviceId);
      } catch (err) {
        // UNIQUE 冲突忽略，其余抛出
        const msg = err instanceof Error ? err.message : '';
        if (!msg.includes('UNIQUE')) throw err;
      }
    } else {
      // 解禁设备
      db.prepare('DELETE FROM muted_devices WHERE device_id = ?').run(deviceId);
    }

    // 广播事件
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      broadcastAdminChange?: () => void;
    } | undefined;
    broadcast?.broadcastAdminChange?.();

    return NextResponse.json({ success: true, deviceId, muted: !!muted });
  } catch (err) {
    console.error('设备禁言操作失败:', err);
    return NextResponse.json({ error: '设备禁言操作失败' }, { status: 500 });
  }
}

/** GET /api/admin/mute-device — 获取禁言设备列表 */
export async function GET(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    if (!isAdmin(session.user)) {
      return NextResponse.json({ error: '权限不足' }, { status: 403 });
    }

    const db = getDb();
    const data = db.prepare(`
      SELECT id, device_id, created_at FROM muted_devices
      ORDER BY created_at DESC
    `).all() as MutedDeviceRow[];

    return NextResponse.json({ devices: data });
  } catch (err) {
    console.error('获取禁言设备列表失败:', err);
    return NextResponse.json({ error: '获取禁言设备列表失败' }, { status: 500 });
  }
}
