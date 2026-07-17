import { NextResponse } from 'next/server';
import {
  authenticateUser,
  authenticateRoot,
  createSession,
  verifyAdminThreePasswords,
  upgradeToAdmin,
  isDeviceBanned,
  isUsernameBanned,
} from '@/lib/auth';
import { getDb } from '@/storage/database/sqlite-client.js';
import {
  getClientIp,
  isIpBanned,
  isRateLimited,
  getRateLimitRemaining,
  recordFailedAttempt,
  clearAttempts,
  logLoginAttempt,
} from '@/lib/security';

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const {
      username, password, password2, password3,
      adminPassword1, adminPassword2, adminPassword3,
      deviceId,
      hardwareId,
    } = body;

    const ipAddress = getClientIp(request);
    const userAgent = request.headers.get('user-agent') || '';

    // === IP 封禁检查 ===
    if (await isIpBanned(ipAddress)) {
      return NextResponse.json({ error: '此 IP 已被封禁，禁止访问' }, { status: 403 });
    }

    // === 速率限制（按 IP）===
    const rateLimitKey = `ip:${ipAddress}`;
    if (isRateLimited(rateLimitKey)) {
      const remain = getRateLimitRemaining(rateLimitKey);
      return NextResponse.json(
        { error: `登录尝试过于频繁，请 ${Math.ceil(remain / 60)} 分钟后再试` },
        { status: 429 },
      );
    }

    // === 设备封禁检查 ===
    if (deviceId && await isDeviceBanned(deviceId)) {
      return NextResponse.json({ error: '此设备已被封禁，无法登录' }, { status: 403 });
    }

    // === Root 管理员三层密码登录 ===
    if (username === 'root') {
      if (!password || !password2 || !password3) {
        return NextResponse.json(
          { error: '管理员需要输入三层密码', layer: 1, needThreePasswords: true },
          { status: 401 },
        );
      }

      const rootUser = await authenticateRoot([password, password2, password3]);
      if (!rootUser) {
        recordFailedAttempt(rateLimitKey);
        recordFailedAttempt(`user:root`);
        await logLoginAttempt('root', ipAddress, false);
        return NextResponse.json(
          { error: '管理员密码验证失败', layer: 1 },
          { status: 401 },
        );
      }

      // Root 单设备限制
      if (deviceId) {
        const db = getDb();
        const existingSession = db.prepare(`
          SELECT device_id FROM chat_sessions
          WHERE user_id = ? AND device_id IS NOT NULL AND device_id != ?
          LIMIT 1
        `).get(rootUser.id, deviceId) as { device_id: string } | undefined;
        if (existingSession) {
          return NextResponse.json({ error: '此账号已在其他设备登录，仅限一台设备' }, { status: 403 });
        }
      }

      clearAttempts(rateLimitKey);
      clearAttempts('user:root');
      await logLoginAttempt('root', ipAddress, true);

      const { token, kickedTokens } = await createSession(rootUser.id, deviceId, {
        ipAddress,
        userAgent,
        hardwareId,
      });

      if (kickedTokens.length > 0) {
        const broadcast = globalThis.__chatBroadcast as { kickByUsername?: (username: string) => void } | undefined;
        if (broadcast?.kickByUsername) broadcast.kickByUsername('root');
      }

      const res = NextResponse.json({ success: true, user: rootUser });
      res.cookies.set('session_token', token, {
        httpOnly: true,
        secure: false, // 生产部署在 HTTPS 反向代理后会自动 secure
        sameSite: 'lax',
        path: '/',
        maxAge: 7 * 24 * 60 * 60, // 7 天
      });
      return res;
    }

    // === 普通用户登录 ===
    if (!username || !password) {
      return NextResponse.json(
        { error: '用户名和密码不能为空' },
        { status: 400 },
      );
    }

    // 用户名封禁检查
    if (await isUsernameBanned(username)) {
      return NextResponse.json({ error: '此用户名已被封禁，无法登录' }, { status: 403 });
    }

    // 用户名级别速率限制
    const userLimitKey = `user:${username}`;
    if (isRateLimited(userLimitKey)) {
      const remain = getRateLimitRemaining(userLimitKey);
      return NextResponse.json(
        { error: `该账号登录尝试过多，请 ${Math.ceil(remain / 60)} 分钟后再试` },
        { status: 429 },
      );
    }

    const authedUser = await authenticateUser(username, password);
    if (!authedUser) {
      recordFailedAttempt(rateLimitKey);
      recordFailedAttempt(userLimitKey);
      await logLoginAttempt(username, ipAddress, false);
      if (username === 'root') {
        return NextResponse.json(
          { error: '管理员需要输入三层密码', layer: 1, needThreePasswords: true },
          { status: 401 },
        );
      }
      return NextResponse.json(
        { error: '用户名或密码错误' },
        { status: 401 },
      );
    }

    // 三层管理员密码验证升级
    let roleUpgrade = false;
    if (adminPassword1 && adminPassword2 && adminPassword3 && authedUser.role !== 'admin') {
      const isValidAdminPwd = await verifyAdminThreePasswords(adminPassword1, adminPassword2, adminPassword3);
      if (isValidAdminPwd) {
        await upgradeToAdmin(authedUser.id);
        authedUser.role = 'admin';
        roleUpgrade = true;
      } else {
        recordFailedAttempt(rateLimitKey);
        await logLoginAttempt(username, ipAddress, false);
        return NextResponse.json(
          { error: '管理员密码错误' },
          { status: 401 },
        );
      }
    }

    // Admin 单设备限制
    if (authedUser.role === 'admin' && deviceId) {
      const db = getDb();
      const existingSession = db.prepare(`
        SELECT device_id FROM chat_sessions
        WHERE user_id = ? AND device_id IS NOT NULL AND device_id != ?
        LIMIT 1
      `).get(authedUser.id, deviceId) as { device_id: string } | undefined;
      if (existingSession) {
        return NextResponse.json({ error: '此账号已在其他设备登录，仅限一台设备' }, { status: 403 });
      }
    }

    clearAttempts(rateLimitKey);
    clearAttempts(userLimitKey);
    await logLoginAttempt(username, ipAddress, true);

    const { token, kickedTokens } = await createSession(authedUser.id, deviceId, {
      ipAddress,
      userAgent,
      hardwareId,
    });

    if (kickedTokens.length > 0) {
      const broadcast = globalThis.__chatBroadcast as { kickByUsername?: (username: string) => void } | undefined;
      if (broadcast?.kickByUsername) broadcast.kickByUsername(username);
    }

    const res = NextResponse.json({
      success: true,
      user: authedUser,
      roleUpgrade,
    });
    res.cookies.set('session_token', token, {
      httpOnly: true,
      secure: false,
      sameSite: 'lax',
      path: '/',
      maxAge: 7 * 24 * 60 * 60, // 7 天
    });

    return res;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : '登录失败';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
