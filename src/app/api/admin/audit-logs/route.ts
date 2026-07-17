import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifyPageSession, isAdmin } from '@/lib/auth';

interface AuditLogRow {
  id: string;
  admin_username: string;
  action: string;
  target_type: string | null;
  target_value: string | null;
  detail: string | null;
  ip_address: string | null;
  created_at: string;
}

/** GET /api/admin/audit-logs — 获取管理员审计日志
 *  查询参数：limit（默认 100，最大 500）、action（筛选动作）、before（游标）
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
    const { searchParams } = new URL(request.url);
    const limit = Math.min(parseInt(searchParams.get('limit') || '100', 10), 500);
    const action = searchParams.get('action');
    const before = searchParams.get('before');

    // 动态构造查询
    const where: string[] = [];
    const params: unknown[] = [];
    if (action) {
      where.push('action = ?');
      params.push(action);
    }
    if (before) {
      where.push('created_at < ?');
      params.push(before);
    }
    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    params.push(limit);

    const data = db.prepare(`
      SELECT id, admin_username, action, target_type, target_value, detail, ip_address, created_at
      FROM admin_audit_logs
      ${whereClause}
      ORDER BY created_at DESC
      LIMIT ?
    `).all(...params) as AuditLogRow[];

    return NextResponse.json({ logs: data });
  } catch (err) {
    console.error('获取审计日志失败:', err);
    return NextResponse.json({ error: '获取审计日志失败' }, { status: 500 });
  }
}
