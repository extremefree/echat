import { NextRequest, NextResponse } from 'next/server';
import { getDb, uuid } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';
import { getClientIp } from '@/lib/security';
import { writeAuditLog } from '@/lib/audit';

interface IpBanRow {
  id: string;
  ip_address: string;
  reason: string | null;
  banned_by: string | null;
  created_at: string;
}

/** POST /api/admin/ban-ip — 封禁/解封 IP */
export async function POST(request: NextRequest) {
  try {
    const session = await verifyPageSession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录或页面已失效' }, { status: 401 });
    }

    if (!isAdmin(session.user)) {
      return NextResponse.json({ error: '权限不足' }, { status: 403 });
    }

    const { ipAddress, banned, reason } = await request.json() as {
      ipAddress: string;
      banned: boolean;
      reason?: string;
    };

    if (!ipAddress) {
      return NextResponse.json({ error: '缺少 IP 地址' }, { status: 400 });
    }

    const db = getDb();

    if (banned) {
      try {
        db.prepare(`
          INSERT INTO ip_bans (id, ip_address, reason, banned_by)
          VALUES (?, ?, ?, ?)
        `).run(uuid(), ipAddress, reason || null, session.user.username);
      } catch (err) {
        // UNIQUE 冲突忽略，其余抛出
        const msg = err instanceof Error ? err.message : '';
        if (!msg.includes('UNIQUE')) throw err;
      }
    } else {
      db.prepare('DELETE FROM ip_bans WHERE ip_address = ?').run(ipAddress);
    }

    // 审计
    await writeAuditLog({
      adminId: session.user.id,
      adminUsername: session.user.username,
      action: banned ? 'ban_ip' : 'unban_ip',
      targetType: 'ip',
      targetValue: ipAddress,
      detail: reason || '',
      ipAddress: getClientIp(request),
    });

    // 广播
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      broadcastAdminChange?: () => void;
    } | undefined;
    broadcast?.broadcastAdminChange?.();

    return NextResponse.json({ success: true, ipAddress, banned: !!banned });
  } catch (err) {
    console.error('IP 封禁操作失败:', err);
    return NextResponse.json({ error: 'IP 封禁操作失败' }, { status: 500 });
  }
}

/** GET /api/admin/ban-ip — 获取 IP 封禁列表 */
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
      SELECT id, ip_address, reason, banned_by, created_at FROM ip_bans
      ORDER BY created_at DESC
    `).all() as IpBanRow[];

    return NextResponse.json({ ips: data });
  } catch (err) {
    console.error('获取 IP 封禁列表失败:', err);
    return NextResponse.json({ error: '获取 IP 封禁列表失败' }, { status: 500 });
  }
}
