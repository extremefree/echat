import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';

/** GET /api/admin/stats — 统计数据
 *  返回：总用户数、总消息数、今日新用户、今日消息、在线用户数、最近登录用户
 */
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

    // 今日起始时间（UTC ISO）
    const todayStart = new Date();
    todayStart.setHours(0, 0, 0, 0);
    const todayStartIso = todayStart.toISOString();

    // 总用户数
    const totalUsersRow = db.prepare('SELECT COUNT(*) as count FROM chat_users').get() as { count: number };
    const totalUsers = totalUsersRow.count;

    // 总消息数
    const totalMessagesRow = db.prepare('SELECT COUNT(*) as count FROM chat_messages').get() as { count: number };
    const totalMessages = totalMessagesRow.count;

    // 在线人数
    const broadcast = (globalThis as Record<string, unknown>).__chatBroadcast as {
      getOnlineClients?: () => Array<{ username: string }>;
    } | undefined;
    const onlineCount = broadcast?.getOnlineClients?.().length || 0;

    // 今日新增用户
    const todayNewUsersRow = db.prepare('SELECT COUNT(*) as count FROM chat_users WHERE created_at >= ?').get(todayStartIso) as { count: number };
    const todayNewUsers = todayNewUsersRow.count;

    // 今日消息数
    const todayMessagesRow = db.prepare('SELECT COUNT(*) as count FROM chat_messages WHERE created_at >= ?').get(todayStartIso) as { count: number };
    const todayMessages = todayMessagesRow.count;

    // 今日活跃用户（按 last_login_at）
    const todayActiveUsersRow = db.prepare('SELECT COUNT(*) as count FROM chat_users WHERE last_login_at >= ?').get(todayStartIso) as { count: number };
    const todayActiveUsers = todayActiveUsersRow.count;

    // 封禁统计
    const bannedIpsRow = db.prepare('SELECT COUNT(*) as count FROM ip_bans').get() as { count: number };
    const bannedDevicesRow = db.prepare('SELECT COUNT(*) as count FROM banned_devices').get() as { count: number };
    const bannedUsernamesRow = db.prepare('SELECT COUNT(*) as count FROM banned_usernames').get() as { count: number };
    // muted 是 INTEGER 0/1
    const mutedUsersRow = db.prepare('SELECT COUNT(*) as count FROM chat_users WHERE muted = 1').get() as { count: number };

    return NextResponse.json({
      totals: {
        users: totalUsers,
        messages: totalMessages,
        online: onlineCount,
      },
      today: {
        newUsers: todayNewUsers,
        messages: todayMessages,
        activeUsers: todayActiveUsers,
      },
      bans: {
        ips: bannedIpsRow.count,
        devices: bannedDevicesRow.count,
        usernames: bannedUsernamesRow.count,
        mutedUsers: mutedUsersRow.count,
      },
      generatedAt: new Date().toISOString(),
    });
  } catch (err) {
    console.error('获取统计数据失败:', err);
    return NextResponse.json({ error: '获取统计数据失败' }, { status: 500 });
  }
}
