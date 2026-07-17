import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifySession, isAdmin } from '@/lib/auth';

export async function POST(request: NextRequest) {
  try {
    const session = await verifySession(request);
    if (!session) {
      return NextResponse.json({ error: '未登录' }, { status: 401 });
    }

    // root 用户不允许通过此接口注销
    if (isAdmin(session.user)) {
      return NextResponse.json({ error: '管理员账号不能注销' }, { status: 403 });
    }

    const db = getDb();

    // 1. 删除该用户的消息
    db.prepare('DELETE FROM chat_messages WHERE user_id = ?').run(session.user.id);

    // 2. 删除该用户的所有 session
    db.prepare('DELETE FROM chat_sessions WHERE user_id = ?').run(session.user.id);

    // 3. 删除用户
    db.prepare('DELETE FROM chat_users WHERE id = ?').run(session.user.id);

    const response = NextResponse.json({ success: true });
    // 清除 session cookie
    response.cookies.set('session_token', '', {
      httpOnly: true,
      secure: false,
      sameSite: 'lax',
      path: '/',
      maxAge: 0,
    });

    return response;
  } catch (err) {
    console.error('注销用户失败:', err);
    return NextResponse.json({ error: '注销用户失败' }, { status: 500 });
  }
}
