/**
 * Coze Chat SDK JWT Token 生成端点
 * 实现会话隔离功能，通过 session_name 字段确保不同用户有独立的对话空间
 */

/**
 * Base64URL 编码（JWT 标准）
 */
function base64UrlEncode(str) {
  return btoa(str)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

/**
 * 导入 PEM 格式的私钥
 */
async function importPrivateKey(pem) {
  // ✅ 验证私钥格式，避免导入错误
  if (!pem.includes('-----BEGIN PRIVATE KEY-----') || !pem.includes('-----END PRIVATE KEY-----')) {
    throw new Error('Invalid private key format. Ensure it is a PKCS8 PEM.');
  }
  
  // 移除 PEM 头尾和换行符
  const pemHeader = '-----BEGIN PRIVATE KEY-----';
  const pemFooter = '-----END PRIVATE KEY-----';
  const pemContents = pem
    .replace(pemHeader, '')
    .replace(pemFooter, '')
    .replace(/\s/g, '');
  
  // Base64 解码
  const binaryDer = atob(pemContents);
  const binaryArray = new Uint8Array(binaryDer.length);
  for (let i = 0; i < binaryDer.length; i++) {
    binaryArray[i] = binaryDer.charCodeAt(i);
  }
  
  // 导入密钥（显式指定哈希算法，避免默认值问题）
  return await crypto.subtle.importKey(
    'pkcs8',
    binaryArray.buffer,
    {
      name: 'RSASSA-PKCS1-v1_5',
      hash: { name: 'SHA-256' },  // ✅ 显式指定哈希算法
    },
    false,
    ['sign']
  );
}

/**
 * 使用私钥对数据进行签名
 */
async function signData(privateKey, data) {
  const encoder = new TextEncoder();
  const signature = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    privateKey,
    encoder.encode(data)
  );
  
  // 将签名转换为 Base64URL 格式
  return base64UrlEncode(String.fromCharCode(...new Uint8Array(signature)));
}

/**
 * JWT 生成核心逻辑
 * 生成包含 session_name 的 JWT，用于会话隔离
 */
async function createJWT(appId, keyId, audience, studentId, privateKeyPEM) {
  const now = Math.floor(Date.now() / 1000);
  
  // 1. JWT Header
  const header = {
    alg: 'RS256',
    typ: 'JWT',
    kid: keyId
  };
  
  // 2. JWT Payload（关键：包含 session_name 用于会话隔离）
  const payload = {
    iss: appId,                    // 应用ID
    aud: audience,                 // 受众（国内版：api.coze.cn，国际版：api.coze.com）
    iat: now,                      // 签发时间
    exp: now + 300,                // ⚠️ 5分钟有效期（官方建议：JWT 仅用于获取 Token，不宜过长）
    jti: `${studentId}-${now}-${crypto.randomUUID()}`,  // 唯一标识（防止重放攻击）
    session_name: studentId          // 🔑 会话隔离的关键字段
  };
  
  // 3. 签名并返回完整 JWT
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const privateKey = await importPrivateKey(privateKeyPEM);
  const signature = await signData(privateKey, `${encodedHeader}.${encodedPayload}`);
  
  return `${encodedHeader}.${encodedPayload}.${signature}`;
}

/**
 * Cloudflare Pages Functions 主处理函数
 * 处理 GET 请求，生成 JWT 并获取 Access Token
 */
export async function onRequestGet(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const studentId = url.searchParams.get('student_id');
  
  // 验证必要参数
  if (!studentId) {
    return new Response(JSON.stringify({ error: 'student_id required' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  try {
    // 1. 验证环境变量
    if (!env.COZE_APP_ID || !env.COZE_KEY_ID || !env.COZE_PRIVATE_KEY) {
      throw new Error('Missing required environment variables: COZE_APP_ID, COZE_KEY_ID, or COZE_PRIVATE_KEY');
    }

    // 2. 生成 JWT（包含 session_name 用于会话隔离）
    const signedJWT = await createJWT(
      env.COZE_APP_ID,
      env.COZE_KEY_ID,
      'api.coze.cn',  // 国内版；国际版用 'api.coze.com'
      studentId,
      env.COZE_PRIVATE_KEY
    );

    console.log(`✅ JWT 生成成功，会话名称: ${studentId}`);

    // 3. 使用 JWT 申请 Access Token
    // 📖 官方文档：https://www.coze.cn/docs/developer_guides/oauth_jwt#2-获取访问令牌
    // 
    // ⚠️ 重要：必须在 Coze 平台的 OAuth 应用中配置并授权以下权限：
    //   - chat：与智能体对话
    //   - getMetadata：获取智能体元数据（含开场白）
    //   - listConversation：列出会话
    //   - createConversation：创建会话
    // 
    // ⚠️ 配置后必须点击"授权"按钮！
    const tokenResponse = await fetch('https://api.coze.cn/api/permission/oauth2/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${signedJWT}`
      },
      body: JSON.stringify({
        duration_seconds: 86399,  // 24小时有效期
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer'
      })
    });

    if (!tokenResponse.ok) {
      const errorText = await tokenResponse.text();
      // ⚠️ 生产环境下不打印完整错误内容，避免泄露敏感信息
      console.error('❌ Failed to exchange token:', tokenResponse.status);
      console.error('❌ 详细错误:', errorText);
      throw new Error(`Token exchange failed: ${tokenResponse.status}`);
    }

    const tokenData = await tokenResponse.json();

    console.log(`✅ Access Token 获取成功，有效期: ${tokenData.expires_in}秒`);

    // 4. 返回 Access Token 和会话信息
    return new Response(JSON.stringify({
      access_token: tokenData.access_token,
      expires_in: tokenData.expires_in,
      session_name: studentId,
      token_type: tokenData.token_type || 'Bearer'
    }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',  // ⚠️ 生产环境建议限制为具体域名
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Cache-Control': 'no-store, no-cache, must-revalidate'
      }
    });
  } catch (error) {
    console.error(`❌ 处理失败: ${error.message}`);
    return new Response(JSON.stringify({ 
      error: error.message,
      timestamp: new Date().toISOString()
    }), {
      status: 500,
      headers: { 
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*'
      }
    });
  }
}

/**
 * 处理 OPTIONS 请求（CORS 预检）
 */
export async function onRequestOptions(context) {
  return new Response(null, {
    status: 200,
    headers: {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Max-Age': '86400'
    }
  });
}