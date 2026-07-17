import { NextRequest, NextResponse } from 'next/server';
import { getDb, uuid } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';

interface BannedUsernameRow {
  id: string;
  username: string;
  created_at: string;
}

/** POST /api/admin/ban-username — 封禁/解封用户名 */
export async function POST(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    if (!isAdmin(session.user)) {
      return NextResponse.json({ error: '权限不足' }, { status: 403 });
    }

    const { username, banned } = await request.json() as { username: string; banned: boolean };
    if (!username) {
      return NextResponse.json({ error: '缺少用户名' }, { status: 400 });
    }

    const db = getDb();

    if (banned) {
      try {
        db.prepare('INSERT INTO banned_usernames (id, username) VALUES (?, ?)').run(uuid(), username);
      } catch (err) {
        // UNIQUE 冲突忽略，其余抛出
        const msg = err instanceof Error ? err.message : '';
        if (!msg.includes('UNIQUE')) throw err;
      }
    } else {
      db.prepare('DELETE FROM banned_usernames WHERE username = ?').run(username);
    }

    // 广播事件
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      broadcastAdminChange?: () => void;
    } | undefined;
    broadcast?.broadcastAdminChange?.();

    return NextResponse.json({ success: true, username, banned: !!banned });
  } catch (err) {
    console.error('用户名封禁操作失败:', err);
    return NextResponse.json({ error: '用户名封禁操作失败' }, { status: 500 });
  }
}

/** GET /api/admin/ban-username — 获取封禁用户名列表 */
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
      SELECT id, username, created_at FROM banned_usernames
      ORDER BY created_at DESC
    `).all() as BannedUsernameRow[];

    return NextResponse.json({ usernames: data });
  } catch (err) {
    console.error('获取封禁用户名列表失败:', err);
    return NextResponse.json({ error: '获取封禁用户名列表失败' }, { status: 500 });
  }
}
