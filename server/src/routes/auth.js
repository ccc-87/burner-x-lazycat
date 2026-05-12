import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import { prisma } from '../utils/prisma.js';
import { authLimiter } from '../middleware/rateLimit.js';
import { validateRegisterData } from '../utils/validation.js';
import { AppErrors, HTTP_STATUS } from '../utils/errors.js';
import { JWT, CRYPTO, ROLES } from '../utils/constants.js';

const router = express.Router();

/**
 * 获取 JWT 密钥
 * - 生产环境：必须设置 JWT_SECRET 环境变量
 * - 开发环境：如果未设置，会生成随机密钥并给出警告
 */
const getJwtSecret = () => {
  if (process.env.JWT_SECRET) {
    return process.env.JWT_SECRET;
  }

  if (process.env.NODE_ENV === 'production') {
    throw new Error('JWT_SECRET must be set in production environment');
  }

  // 开发环境：生成随机密钥（每次启动会变化，但给出警告）
  const devSecret = 'dev-secret-' + crypto.randomBytes(16).toString('hex');
  console.warn('⚠️  Using auto-generated JWT_SECRET for development. Set JWT_SECRET env var for production.');
  return devSecret;
};

const JWT_SECRET = getJwtSecret();
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || JWT.DEFAULT_EXPIRES_IN;

function signUserToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
}

function envValue(...names) {
  for (const name of names) {
    const value = process.env[name];
    if (!value) continue;
    const trimmed = String(value).trim();
    if (!trimmed || trimmed.startsWith('${')) continue;
    return trimmed;
  }
  return '';
}

function trimTrailingSlash(value) {
  return String(value || '').replace(/\/+$/, '');
}

function getLazycatIssuerUri() {
  const explicitIssuer = envValue(
    'OIDC_ISSUER_URI',
    'OIDC_ISSUER',
    'LAZYCAT_AUTH_OIDC_ISSUER_URI',
    'LAZYCAT_AUTH_OIDC_ISSUER'
  );
  if (explicitIssuer) return trimTrailingSlash(explicitIssuer);

  const boxDomain = envValue('LAZYCAT_BOX_DOMAIN');
  if (boxDomain) return `https://${boxDomain}/sys/oauth`;

  const boxName = envValue('LAZYCAT_BOX_NAME');
  if (boxName) return `https://${boxName}.heiyu.space/sys/oauth`;

  return '';
}

function issuerEndpoint(issuerUri, path) {
  if (!issuerUri) return '';
  return `${trimTrailingSlash(issuerUri)}/${path}`;
}

function getExternalOrigin(req) {
  const publicOrigin = envValue('OIDC_PUBLIC_ORIGIN', 'PUBLIC_ORIGIN', 'APP_URL');
  if (publicOrigin) return trimTrailingSlash(publicOrigin);

  const appDomain = envValue('LAZYCAT_APP_DOMAIN');
  if (appDomain) return `https://${appDomain}`;

  const forwardedProto = req.get('X-Forwarded-Proto');
  const proto = forwardedProto ? forwardedProto.split(',')[0].trim() : req.protocol;
  const host = req.get('X-Forwarded-Host') || req.get('Host');
  return `${proto}://${host}`;
}

function getOidcConfig(req) {
  const issuerUri = getLazycatIssuerUri();
  const clientId = envValue('OIDC_CLIENT_ID', 'LAZYCAT_AUTH_OIDC_CLIENT_ID');
  const clientSecret = envValue('OIDC_CLIENT_SECRET', 'LAZYCAT_AUTH_OIDC_CLIENT_SECRET');
  const authUri = envValue('OIDC_AUTH_URI', 'LAZYCAT_AUTH_OIDC_AUTH_URI') || issuerEndpoint(issuerUri, 'auth');
  const tokenUri = envValue('OIDC_TOKEN_URI', 'LAZYCAT_AUTH_OIDC_TOKEN_URI') || issuerEndpoint(issuerUri, 'token');
  const userinfoUri = envValue('OIDC_USERINFO_URI', 'LAZYCAT_AUTH_OIDC_USERINFO_URI') || issuerEndpoint(issuerUri, 'userinfo');
  const redirectPath = envValue('OIDC_REDIRECT_PATH') || '/api/auth/oidc/callback';
  const origin = getExternalOrigin(req);

  return {
    clientId,
    clientSecret,
    issuerUri,
    authUri,
    tokenUri,
    userinfoUri,
    redirectUri: `${origin}${redirectPath}`
  };
}

function requireOidcConfig(config) {
  const missing = [];
  for (const key of ['clientId', 'clientSecret', 'authUri', 'tokenUri', 'userinfoUri']) {
    if (!config[key]) missing.push(key);
  }
  if (missing.length > 0) {
    throw AppErrors.validation(`OIDC configuration missing: ${missing.join(', ')}`);
  }
}

function safeRedirect(value) {
  if (!value) return '/';
  try {
    const url = new URL(value, 'http://local.invalid');
    if (url.origin !== 'http://local.invalid') return '/';
    if (url.pathname.endsWith('/login.html')) return '/';
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return '/';
  }
}

function htmlEscape(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function scriptString(value) {
  return JSON.stringify(String(value)).replaceAll('</', '<\\/');
}

function decodeJwtPayload(token) {
  if (!token) return {};
  try {
    const payload = token.split('.')[1];
    if (!payload) return {};
    const normalized = payload.replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(Buffer.from(normalized, 'base64').toString('utf8'));
  } catch {
    return {};
  }
}

function oidcRole(claims) {
  const values = [
    claims.role,
    claims.group,
    claims.groups,
    claims.roles,
    claims.lzc_role,
    claims.user_groups,
    claims['X-HC-User-Role']
  ].flatMap((value) => Array.isArray(value) ? value : [value]);
  return values.some((value) => String(value || '').toUpperCase() === 'ADMIN') ? ROLES.ADMIN : ROLES.USER;
}

function oidcUserFromClaims(claims) {
  const uid = String(claims.sub || claims.preferred_username || claims.name || claims.email || '').trim();
  if (!uid) {
    throw AppErrors.unauthorized('OIDC userinfo missing subject');
  }
  const safeUid = uid.replace(/[^a-zA-Z0-9._-]/g, '_');
  return {
    uid,
    email: claims.email || `${safeUid}@lazycat.local`,
    name: claims.name || claims.preferred_username || uid,
    role: oidcRole(claims)
  };
}

function getLazycatUser(req) {
  const uid = req.get('X-HC-User-ID');
  if (!uid) return null;
  const roleHeader = req.get('X-HC-User-Role') || 'NORMAL';
  const role = roleHeader === 'ADMIN' ? ROLES.ADMIN : ROLES.USER;
  const safeUid = String(uid).trim();
  const email = `${safeUid.replace(/[^a-zA-Z0-9._-]/g, '_')}@lazycat.local`;
  return {
    uid: safeUid,
    email,
    role,
    name: safeUid
  };
}

async function ensureLazycatUser(lazycatUser) {
  const existing = await prisma.user.findUnique({
    where: { email: lazycatUser.email }
  });

  if (existing) {
    if (!existing.isActive) {
      await prisma.user.update({
        where: { id: existing.id },
        data: { isActive: true }
      });
      return { ...existing, isActive: true };
    }
    if (existing.role !== lazycatUser.role || existing.name !== lazycatUser.name) {
      return prisma.user.update({
        where: { id: existing.id },
        data: { role: lazycatUser.role, name: lazycatUser.name }
      });
    }
    return existing;
  }

  const randomPassword = crypto.randomBytes(32).toString('hex');
  const hashedPassword = await bcrypt.hash(randomPassword, CRYPTO.BCRYPT_ROUNDS);
  const user = await prisma.user.create({
    data: {
      email: lazycatUser.email,
      password: hashedPassword,
      name: lazycatUser.name,
      role: lazycatUser.role,
      isActive: true
    }
  });

  await prisma.userSettings.create({
    data: { userId: user.id }
  });

  return user;
}

router.post('/lazycat', async (req, res, next) => {
  try {
    const lazycatUser = getLazycatUser(req);
    if (!lazycatUser) {
      throw AppErrors.unauthorized('Lazycat login header missing');
    }

    const user = await ensureLazycatUser(lazycatUser);
    const token = signUserToken(user);

    res.status(HTTP_STATUS.OK).json({
      success: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role
      }
    });
  } catch (error) {
    next(error);
  }
});

router.get('/oidc/start', async (req, res, next) => {
  try {
    const config = getOidcConfig(req);
    requireOidcConfig(config);

    const state = crypto.randomBytes(24).toString('base64url');
    const nonce = crypto.randomBytes(24).toString('base64url');
    const redirect = safeRedirect(req.query.redirect);
    const cookieOptions = {
      httpOnly: true,
      sameSite: 'lax',
      secure: req.secure || req.get('X-Forwarded-Proto') === 'https',
      maxAge: 10 * 60 * 1000
    };

    res.cookie('pbx_oidc_state', state, cookieOptions);
    res.cookie('pbx_oidc_nonce', nonce, cookieOptions);
    res.cookie('pbx_oidc_redirect', redirect, cookieOptions);

    const authUrl = new URL(config.authUri);
    authUrl.searchParams.set('client_id', config.clientId);
    authUrl.searchParams.set('redirect_uri', config.redirectUri);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('scope', 'openid profile email groups');
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('nonce', nonce);

    res.redirect(authUrl.toString());
  } catch (error) {
    next(error);
  }
});

router.get('/oidc/callback', async (req, res, next) => {
  try {
    const { code, state, error, error_description: errorDescription } = req.query;
    if (error) {
      throw AppErrors.unauthorized(`OIDC login failed: ${errorDescription || error}`);
    }
    if (!code || !state || state !== req.cookies?.pbx_oidc_state) {
      throw AppErrors.unauthorized('Invalid OIDC callback state');
    }

    const config = getOidcConfig(req);
    requireOidcConfig(config);

    const tokenBody = new URLSearchParams({
      grant_type: 'authorization_code',
      code: String(code),
      redirect_uri: config.redirectUri,
      client_id: config.clientId,
      client_secret: config.clientSecret
    });

    const tokenResponse = await fetch(config.tokenUri, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: tokenBody
    });
    const tokenData = await tokenResponse.json().catch(() => ({}));
    if (!tokenResponse.ok || !tokenData.access_token) {
      throw AppErrors.unauthorized(`OIDC token exchange failed: ${tokenData.error_description || tokenData.error || tokenResponse.status}`);
    }

    const userinfoResponse = await fetch(config.userinfoUri, {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    const userinfo = await userinfoResponse.json().catch(() => ({}));
    if (!userinfoResponse.ok) {
      throw AppErrors.unauthorized(`OIDC userinfo failed: ${userinfo.error_description || userinfo.error || userinfoResponse.status}`);
    }

    const idTokenClaims = decodeJwtPayload(tokenData.id_token);
    if (idTokenClaims.nonce && idTokenClaims.nonce !== req.cookies?.pbx_oidc_nonce) {
      throw AppErrors.unauthorized('Invalid OIDC nonce');
    }

    const oidcUser = oidcUserFromClaims({ ...idTokenClaims, ...userinfo });
    const user = await ensureLazycatUser(oidcUser);
    const appToken = signUserToken(user);
    const redirect = safeRedirect(req.cookies?.pbx_oidc_redirect);

    res.clearCookie('pbx_oidc_state');
    res.clearCookie('pbx_oidc_nonce');
    res.clearCookie('pbx_oidc_redirect');
    res.type('html').send(`<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>OIDC Login</title></head>
<body>
<p>${htmlEscape('登录成功，正在返回应用...')}</p>
<script>
localStorage.setItem('auth_token', ${scriptString(appToken)});
window.location.replace(${scriptString(redirect)});
</script>
</body>
</html>`);
  } catch (error) {
    next(error);
  }
});

// 注册
router.post('/register', authLimiter, async (req, res, next) => {
  try {
    const { email, password, name } = req.body;

    // 使用验证工具验证输入
    const validation = validateRegisterData({ email, password, name });
    if (!validation.valid) {
      return res.status(HTTP_STATUS.BAD_REQUEST).json({
        error: 'Validation failed',
        errors: validation.errors
      });
    }

    // 检查用户是否已存在
    const existingUser = await prisma.user.findUnique({
      where: { email }
    });

    if (existingUser) {
      throw AppErrors.conflict('User already exists');
    }

    // 密码加密
    const hashedPassword = await bcrypt.hash(password, CRYPTO.BCRYPT_ROUNDS);

    // 创建用户
    const user = await prisma.user.create({
      data: {
        email,
        password: hashedPassword,
        name,
        role: ROLES.USER
      }
    });

    // 创建默认设置
    await prisma.userSettings.create({
      data: {
        userId: user.id
      }
    });

    // 生成 JWT
    const token = signUserToken(user);

    res.status(HTTP_STATUS.CREATED).json({
      success: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role
      }
    });

  } catch (error) {
    next(error);
  }
});

// 登录
router.post('/login', authLimiter, async (req, res, next) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      throw AppErrors.validation('Email and password are required');
    }

    // 查找用户
    const user = await prisma.user.findUnique({
      where: { email }
    });

    if (!user) {
      throw AppErrors.unauthorized('Invalid credentials');
    }

    // 验证密码
    const isValidPassword = await bcrypt.compare(password, user.password);

    if (!isValidPassword) {
      throw AppErrors.unauthorized('Invalid credentials');
    }

    // 检查账户状态
    if (!user.isActive) {
      throw AppErrors.forbidden('Account is disabled');
    }

    // 生成 JWT
    const token = signUserToken(user);

    res.status(HTTP_STATUS.OK).json({
      success: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role
      }
    });

  } catch (error) {
    next(error);
  }
});

// 获取当前用户信息
router.get('/me', async (req, res, next) => {
  try {
    const token = req.headers.authorization?.split(' ')[1];

    if (!token) {
      throw AppErrors.unauthorized('Authentication required');
    }

    const decoded = jwt.verify(token, JWT_SECRET);

    const user = await prisma.user.findUnique({
      where: { id: decoded.id },
      select: {
        id: true,
        email: true,
        name: true,
        role: true,
        createdAt: true
      }
    });

    if (!user) {
      throw AppErrors.notFound('User');
    }

    res.status(HTTP_STATUS.OK).json({ user });

  } catch (error) {
    next(error);
  }
});

export default router;
