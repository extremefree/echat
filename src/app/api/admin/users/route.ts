import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';
import { getClientIp } from '@/lib/security';
import { writeAuditLog } from '@/lib/audit';

interface UserRow {
  id: string;
  username: string;
  role: string;
  email: string | null;
  muted: number;
  hardware_id: string | null;
  last_login_at: string | null;
  last_login_ip: string | null;
  created_at: string;
}

interface SessionRow {
  user_id: string;
  device_id: string;
  ip_address: string | null;
  last_active_at: string | null;
  created_at: string;
}

/** GET /api/admin/users — 获取所有用户列表（admin only） */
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

    const users = db.prepare(`
      SELECT id, username, role, email, muted, hardware_id, last_login_at, last_login_ip, created_at
      FROM chat_users
      ORDER BY created_at ASC
    `).all() as UserRow[];

    // 同时获取 session 中的 device_id 信息
    const sessions = db.prepare(`
      SELECT user_id, device_id, ip_address, last_active_at, created_at
      FROM chat_sessions
      WHERE device_id IS NOT NULL
    `).all() as SessionRow[];

    const deviceMap = new Map<string, Array<{ device_id: string; ip_address: string | null; last_active_at: string | null; login_at: string }>>();
    for (const s of sessions) {
      if (!deviceMap.has(s.user_id)) deviceMap.set(s.user_id, []);
      deviceMap.get(s.user_id)!.push({
        device_id: s.device_id,
        ip_address: s.ip_address,
        last_active_at: s.last_active_at,
        login_at: s.created_at,
      });
    }

    return NextResponse.json({
      users: users.map(u => ({
        ...u,
        muted: !!u.muted,
        device_ids: (deviceMap.get(u.id) || []).map(d => d.device_id),
        sessions: deviceMap.get(u.id) || [],
      })),
    });
  } catch (err) {
    console.error('获取用户列表失败:', err);
    return NextResponse.json({ error: '获取用户列表失败' }, { status: 500 });
  }
}

/** DELETE /api/admin/users — 删除指定用户（admin only） */
export async function DELETE(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    if (!isAdmin(session.user)) {
      return NextResponse.json({ error: '权限不足' }, { status: 403 });
    }

    const { userId } = await request.json() as { userId: string };
    if (!userId) {
      return NextResponse.json({ error: '缺少用户ID' }, { status: 400 });
    }

    if (userId === session.user.id) {
      return NextResponse.json({ error: '不能删除自己' }, { status: 400 });
    }

    const db = getDb();

    // 先获取用户名（删除后就查不到了）
    const userData = db.prepare('SELECT username, role FROM chat_users WHERE id = ?').get(userId) as
      | { username: string; role: string }
      | undefined;
    const deletedUsername = userData?.username;
    const deletedRole = userData?.role;

    // 保护其他管理员/root 不被删除
    if (deletedRole === 'admin') {
      return NextResponse.json({ error: '不能删除管理员账号' }, { status: 400 });
    }

    // 删除用户的消息、session、账号
    db.prepare('DELETE FROM chat_messages WHERE user_id = ?').run(userId);
    db.prepare('DELETE FROM chat_sessions WHERE user_id = ?').run(userId);
    db.prepare('DELETE FROM chat_users WHERE id = ?').run(userId);

    // 审计
    await writeAuditLog({
      adminId: session.user.id,
      adminUsername: session.user.username,
      action: 'delete_user',
      targetType: 'user',
      targetValue: deletedUsername || userId,
      ipAddress: getClientIp(request),
    });

    // 广播事件
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      broadcastAdminChange?: () => void;
      broadcastUserDeleted?: (username: string) => void;
    } | undefined;
    broadcast?.broadcastAdminChange?.();
    if (deletedUsername) {
      broadcast?.broadcastUserDeleted?.(deletedUsername);
    }

    return NextResponse.json({ success: true });
  } catch (err) {
    console.error('删除用户失败:', err);
    return NextResponse.json({ error: '删除用户失败' }, { status: 500 });
  }
}
