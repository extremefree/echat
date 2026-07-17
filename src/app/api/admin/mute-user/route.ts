import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';

/** POST /api/admin/mute-user — 禁言/解禁用户 */
export async function POST(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    if (!isAdmin(session.user)) {
      return NextResponse.json({ error: '权限不足' }, { status: 403 });
    }

    const { userId, username, muted } = await request.json() as {
      userId?: string;
      username?: string;
      muted: boolean;
    };

    const db = getDb();

    // 支持通过 userId 或 username 查找用户
    let targetId = userId;
    if (!targetId && username) {
      const row = db.prepare('SELECT id FROM chat_users WHERE username = ?').get(username) as
        | { id: string }
        | undefined;
      targetId = row?.id;
    }

    if (!targetId) {
      return NextResponse.json({ error: '缺少用户ID或用户名' }, { status: 400 });
    }

    db.prepare('UPDATE chat_users SET muted = ? WHERE id = ?').run(muted ? 1 : 0, targetId);

    // 广播事件
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      broadcastAdminChange?: () => void;
      broadcastUserMuted?: (username: string, muted: boolean) => void;
    } | undefined;
    broadcast?.broadcastAdminChange?.();
    if (username) {
      broadcast?.broadcastUserMuted?.(username, !!muted);
    }

    return NextResponse.json({ success: true, userId: targetId, muted: !!muted });
  } catch (err) {
    console.error('禁言操作失败:', err);
    return NextResponse.json({ error: '禁言操作失败' }, { status: 500 });
  }
}
