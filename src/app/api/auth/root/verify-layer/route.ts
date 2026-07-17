import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/storage/database/sqlite-client.js';
import { verifyPassword } from '@/lib/auth';

/** POST /api/auth/root/verify-layer
 * 分步验证 root 的某一层密码
 * Body: { layer: 1|2|3, password: string }
 * Returns: { success: true } 或 { error: string }
 */
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { layer, password } = body as { layer: number; password: string };

    if (!layer || layer < 1 || layer > 3) {
      return NextResponse.json({ error: '无效的密码层级' }, { status: 400 });
    }
    if (!password) {
      return NextResponse.json({ error: '请输入密码' }, { status: 400 });
    }

    const db = getDb();
    const data = db.prepare(`
      SELECT password_hash, password2_hash, password3_hash
      FROM chat_users
      WHERE username = 'root' AND role = 'admin'
    `).get() as
      | { password_hash: string; password2_hash: string | null; password3_hash: string | null }
      | undefined;

    if (!data) {
      return NextResponse.json({ error: '管理员账号不存在' }, { status: 404 });
    }

    const hashField = layer === 1 ? 'password_hash' : layer === 2 ? 'password2_hash' : 'password3_hash';
    const hash = data[hashField];

    if (!hash) {
      return NextResponse.json({ error: `第${layer}层密码未设置` }, { status: 400 });
    }

    const valid = await verifyPassword(password, hash);
    if (!valid) {
      return NextResponse.json(
        { error: `第${layer}层密码错误` },
        { status: 401 },
      );
    }

    return NextResponse.json({ success: true });
  } catch (err) {
    const message = err instanceof Error ? err.message : '验证失败';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
