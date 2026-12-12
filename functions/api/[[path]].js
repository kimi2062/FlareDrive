/**
 * IKIMI Drive Pro — Cloudflare Pages Functions Backend (R2 + Hardened HMAC Auth + Recursive ACL + E2EE + Office Online Save)
 * 100% 兼容原有 R2 绑定 (env.BUCKET) 与 .ikimi_db.json 数据格式
 *
 * 推荐在 Cloudflare Pages/Workers 设置环境变量（Variables & Secrets）：
 *   - ADMIN_PASSWORD : 管理员登录密码（强烈建议设置，未设置时兼容旧版密码）
 *   - TOKEN_SECRET   : 用于签发 HMAC-SHA256 会话令牌的随机密钥（未设置时自动基于密码派生）
 *   - REQUIRE_AUTH_WRITE : 设为 "true" 时，所有上传/建目录/重命名/编辑保存/复制均需先登录管理员
 */

const LEGACY_B64 = "aWtpbWk1MjA=";
const DB_FILE = ".ikimi_db.json";
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 天有效期

// ==================== Crypto & Auth Helpers ====================
async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function getExpectedPassword(env) {
  if (env.ADMIN_PASSWORD && String(env.ADMIN_PASSWORD).trim().length > 0) {
    return String(env.ADMIN_PASSWORD).trim();
  }
  return atob(LEGACY_B64);
}

async function getHmacKey(env) {
  const secret = env.TOKEN_SECRET || ("ikimi-hmac-v2:" + getExpectedPassword(env));
  const keyBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

function toBase64Url(bytes) {
  let bin = "";
  bytes.forEach(b => { bin += String.fromCharCode(b); });
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function issueSignedToken(env) {
  const payload = {
    v: 2,
    iat: Date.now(),
    exp: Date.now() + TOKEN_TTL_MS,
    nonce: crypto.randomUUID().slice(0, 12)
  };
  const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await getHmacKey(env);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payloadB64));
  const sigB64 = toBase64Url(new Uint8Array(sig));
  return `${payloadB64}.${sigB64}`;
}

async function verifyToken(req, env) {
  const rawToken = req.headers.get("X-Auth-Token") || new URL(req.url).searchParams.get("token");
  if (!rawToken || !rawToken.includes(".")) return false;
  const parts = rawToken.split(".");
  if (parts.length !== 2) return false;
  const [payloadB64, sigB64] = parts;
  try {
    const key = await getHmacKey(env);
    const sigBytes = fromBase64Url(sigB64);
    const ok = await crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(payloadB64));
    if (!ok) return false;
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64)));
    if (!payload || typeof payload.exp !== "number" || Date.now() > payload.exp) return false;
    return true;
  } catch (_) {
    return false;
  }
}

// ==================== DB & Recursive ACL Helpers ====================
async function getDB(env) {
  try {
    const obj = await env.BUCKET.get(DB_FILE);
    if (!obj) return { items: [] };
    const data = await obj.json();
    return data && Array.isArray(data.items) ? data : { items: [] };
  } catch (_) {
    return { items: [] };
  }
}

async function saveDB(env, db) {
  await env.BUCKET.put(DB_FILE, JSON.stringify(db), {
    httpMetadata: { contentType: "application/json; charset=utf-8" }
  });
}

// 递归向上检查祖先目录是否受保护，彻底杜绝子目录越权访问
function isProtectedRecursive(db, itemOrId) {
  const map = new Map(db.items.map(i => [i.id, i]));
  let cur = typeof itemOrId === "string" ? map.get(itemOrId) : itemOrId;
  const visited = new Set();
  while (cur && !visited.has(cur.id)) {
    if (cur.isProtected) return true;
    visited.add(cur.id);
    if (!cur.parentId || cur.parentId === "root") break;
    cur = map.get(cur.parentId);
  }
  return false;
}

function jsonResp(data, status = 200, corsHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
  });
}

// ==================== Main Request Handler ====================
export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api\/?/, "");

  const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS, HEAD",
    "Access-Control-Allow-Headers": "Content-Type, X-Auth-Token, Range",
    "Access-Control-Expose-Headers": "Content-Length, Content-Range, Content-Disposition",
    "X-Content-Type-Options": "nosniff"
  };

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (!env.BUCKET) {
    return jsonResp({ error: "BUCKET_UNBOUND" }, 500, corsHeaders);
  }

  const isAuthed = await verifyToken(request, env);
  const requireWriteAuth = String(env.REQUIRE_AUTH_WRITE || "").toLowerCase() === "true";

  // 1. 管理员登录校验（签发 HMAC-SHA256 有时效令牌）
  if (path === "auth/verify" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const inputPwd = String(body.password || "");
    const expectedPwd = getExpectedPassword(env);
    const [h1, h2] = await Promise.all([sha256Hex(inputPwd), sha256Hex(expectedPwd)]);
    if (timingSafeEqual(h1, h2)) {
      const token = await issueSignedToken(env);
      return jsonResp({
        token,
        expiresInDays: 7,
        usingEnvPassword: Boolean(env.ADMIN_PASSWORD)
      }, 200, corsHeaders);
    }
    return jsonResp({ error: "AUTH_FAILED" }, 403, corsHeaders);
  }

  // 2. 会话状态检查
  if (path === "auth/status" && request.method === "GET") {
    return jsonResp({
      authenticated: isAuthed,
      usingEnvPassword: Boolean(env.ADMIN_PASSWORD),
      requireWriteAuth
    }, 200, corsHeaders);
  }

  // 3. 上锁 / 解锁文件或目录
  if (path === "auth/protect" && request.method === "POST") {
    if (!isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const { ids, protect } = await request.json().catch(() => ({ ids: [], protect: false }));
    const db = await getDB(env);
    const idSet = new Set(ids || []);
    db.items = db.items.map(i => (idSet.has(i.id) ? { ...i, isProtected: Boolean(protect) } : i));
    await saveDB(env, db);
    return jsonResp({ success: true }, 200, corsHeaders);
  }

  // 4. 存储统计仪表盘
  if (path === "stats" && request.method === "GET") {
    const db = await getDB(env);
    const visible = isAuthed ? db.items : db.items.filter(i => !isProtectedRecursive(db, i));
    let totalSize = 0, fileCount = 0, folderCount = 0, encryptedCount = 0, protectedCount = 0;
    for (const item of visible) {
      if (item.isFolder) folderCount++;
      else {
        fileCount++;
        totalSize += Number(item.size) || 0;
      }
      if (item.isEncrypted) encryptedCount++;
      if (item.isProtected) protectedCount++;
    }
    return jsonResp({ totalSize, fileCount, folderCount, encryptedCount, protectedCount }, 200, corsHeaders);
  }

  // 5. 获取目录文件列表（带递归祖先权限校验）
  if (path === "files" && request.method === "GET") {
    const parentId = url.searchParams.get("parentId") || "root";
    const db = await getDB(env);
    if (parentId !== "root" && isProtectedRecursive(db, parentId) && !isAuthed) {
      return jsonResp({ error: "LOCKED_FOLDER" }, 403, corsHeaders);
    }
    const list = db.items.filter(i => i.parentId === parentId);
    return jsonResp(list, 200, corsHeaders);
  }

  // 6. 获取全部项（修复：未登录自动过滤受保护目录及其子项，杜绝泄露）
  if (path === "all-items" && request.method === "GET") {
    const db = await getDB(env);
    const safeList = isAuthed
      ? db.items
      : db.items.filter(i => !isProtectedRecursive(db, i));
    return jsonResp(safeList, 200, corsHeaders);
  }

  // 7. 创建文件夹
  if (path === "folder/create" && request.method === "POST") {
    if (requireWriteAuth && !isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const { name, parentId } = await request.json().catch(() => ({}));
    if (!name || !String(name).trim()) return jsonResp({ error: "INVALID_NAME" }, 400, corsHeaders);
    const db = await getDB(env);
    const pid = parentId || "root";
    if (pid !== "root" && isProtectedRecursive(db, pid) && !isAuthed) {
      return jsonResp({ error: "LOCKED_FOLDER" }, 403, corsHeaders);
    }
    const folder = {
      id: crypto.randomUUID(),
      name: String(name).trim(),
      parentId: pid,
      isFolder: true,
      size: 0,
      createdAt: Date.now(),
      isProtected: false
    };
    db.items.push(folder);
    await saveDB(env, db);
    return jsonResp({ folder }, 200, corsHeaders);
  }

  // 8. 上传文件（支持普通上传与前端 AES-256-GCM 端到端加密上传）
  if (path === "upload" && request.method === "POST") {
    if (requireWriteAuth && !isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const formData = await request.formData();
    const file = formData.get("file");
    if (!file) return jsonResp({ error: "NO_FILE" }, 400, corsHeaders);
    const parentId = formData.get("parentId") || "root";
    const isEncrypted = formData.get("isEncrypted") === "true";
    const originalName = formData.get("originalName") || file.name;
    const originalType = formData.get("originalType") || file.type || "application/octet-stream";

    const db = await getDB(env);
    if (parentId !== "root" && isProtectedRecursive(db, parentId) && !isAuthed) {
      return jsonResp({ error: "LOCKED_FOLDER" }, 403, corsHeaders);
    }

    const fileId = crypto.randomUUID();
    await env.BUCKET.put(fileId, file.stream(), {
      httpMetadata: { contentType: isEncrypted ? "application/octet-stream" : originalType }
    });

    const fileMeta = {
      id: fileId,
      name: String(originalName),
      parentId,
      isFolder: false,
      size: file.size,
      type: originalType,
      uploadedAt: Date.now(),
      isProtected: false,
      isEncrypted,
      encAlgo: isEncrypted ? "AES-256-GCM-PBKDF2" : undefined
    };

    db.items.push(fileMeta);
    await saveDB(env, db);
    return jsonResp({ file: fileMeta }, 200, corsHeaders);
  }

  // 9. 在线预览 / 流式读取（支持 Range & 递归鉴权）
  if (path === "view") {
    const id = url.searchParams.get("id");
    const db = await getDB(env);
    const item = db.items.find(i => i.id === id);
    if (!item) return new Response("Not Found", { status: 404, headers: corsHeaders });
    if (isProtectedRecursive(db, item) && !isAuthed) {
      return new Response(null, { status: 403, headers: corsHeaders });
    }
    if (request.method === "HEAD") {
      return new Response(null, { status: 200, headers: corsHeaders });
    }

    const obj = await env.BUCKET.get(id, { range: request.headers.get("Range") });
    if (!obj) return new Response("Not Found", { status: 404, headers: corsHeaders });

    const headers = new Headers(corsHeaders);
    obj.writeHttpMetadata(headers);
    headers.set("etag", obj.httpEtag);
    headers.set("Content-Disposition", "inline");

    if (!item.isEncrypted) {
      const currentType = headers.get("Content-Type");
      if (!currentType || currentType === "application/octet-stream") {
        const ext = (item.name || "").split(".").pop().toLowerCase();
        const mimeMap = {
          jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif",
          webp: "image/webp", bmp: "image/bmp", svg: "image/svg+xml",
          mp4: "video/mp4", webm: "video/webm", ogg: "video/ogg",
          mp3: "audio/mpeg", wav: "audio/wav", flac: "audio/flac", aac: "audio/aac",
          pdf: "application/pdf", txt: "text/plain; charset=utf-8", md: "text/plain; charset=utf-8",
          csv: "text/csv; charset=utf-8", json: "application/json", js: "application/javascript",
          docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
          xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
          xls: "application/vnd.ms-excel",
          pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        };
        if (mimeMap[ext]) headers.set("Content-Type", mimeMap[ext]);
      }
    } else {
      headers.set("Content-Type", "application/octet-stream");
    }

    if (obj.range) {
      headers.set("Content-Range", `bytes ${obj.range.offset}-${obj.range.end}/${obj.size}`);
    }
    return new Response(obj.body, { status: obj.range ? 206 : 200, headers });
  }

  // 10. 下载文件（带递归鉴权）
  if (path === "download") {
    const id = url.searchParams.get("id");
    const db = await getDB(env);
    const item = db.items.find(i => i.id === id);
    if (!item) return new Response("Not Found", { status: 404, headers: corsHeaders });
    if (isProtectedRecursive(db, item) && !isAuthed) {
      return jsonResp({ error: "LOCKED_FILE" }, 403, corsHeaders);
    }
    if (request.method === "HEAD") {
      return new Response(null, { status: 200, headers: corsHeaders });
    }
    const obj = await env.BUCKET.get(id);
    if (!obj) return new Response("Not Found", { status: 404, headers: corsHeaders });

    const headers = new Headers(corsHeaders);
    const dlName = item.isEncrypted ? `${item.name}.ikenc` : item.name;
    headers.set("Content-Disposition", `attachment; filename*=UTF-8''${encodeURIComponent(dlName)}`);
    headers.set("Content-Type", item.isEncrypted ? "application/octet-stream" : (item.type || "application/octet-stream"));
    return new Response(obj.body, { headers });
  }

  // 11. 新建文本文件
  if (path === "text/create" && request.method === "POST") {
    if (requireWriteAuth && !isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const { name, parentId, content } = await request.json().catch(() => ({}));
    const db = await getDB(env);
    const pid = parentId || "root";
    if (pid !== "root" && isProtectedRecursive(db, pid) && !isAuthed) {
      return jsonResp({ error: "LOCKED_FOLDER" }, 403, corsHeaders);
    }
    const fileId = crypto.randomUUID();
    const bytes = new TextEncoder().encode(String(content || ""));
    await env.BUCKET.put(fileId, bytes, { httpMetadata: { contentType: "text/plain; charset=utf-8" } });
    const fileMeta = {
      id: fileId,
      name: String(name || "未命名.txt"),
      parentId: pid,
      isFolder: false,
      size: bytes.length,
      type: "text/plain; charset=utf-8",
      uploadedAt: Date.now(),
      isProtected: false
    };
    db.items.push(fileMeta);
    await saveDB(env, db);
    return jsonResp({ file: fileMeta }, 200, corsHeaders);
  }

  // 12. 保存文本文件
  if (path === "text/save" && request.method === "POST") {
    if (requireWriteAuth && !isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const { id, name, content } = await request.json().catch(() => ({}));
    const db = await getDB(env);
    const item = db.items.find(i => i.id === id);
    if (!item) return new Response("Not Found", { status: 404, headers: corsHeaders });
    if (isProtectedRecursive(db, item) && !isAuthed) return jsonResp({ error: "LOCKED_FILE" }, 403, corsHeaders);
    const bytes = new TextEncoder().encode(String(content || ""));
    await env.BUCKET.put(id, bytes, { httpMetadata: { contentType: "text/plain; charset=utf-8" } });
    item.name = name || item.name;
    item.size = bytes.length;
    item.uploadedAt = Date.now();
    await saveDB(env, db);
    return jsonResp({ file: item }, 200, corsHeaders);
  }

  // 12b. 覆盖保存二进制 / Office (.docx/.xlsx/.pptx) / 重加密文件
  if (path === "file/replace" && request.method === "POST") {
    if (requireWriteAuth && !isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const formData = await request.formData();
    const id = formData.get("id");
    const file = formData.get("file");
    if (!id || !file) return jsonResp({ error: "INVALID_PARAMS" }, 400, corsHeaders);

    const db = await getDB(env);
    const item = db.items.find(i => i.id === id);
    if (!item) return new Response("Not Found", { status: 404, headers: corsHeaders });
    if (isProtectedRecursive(db, item) && !isAuthed) return jsonResp({ error: "LOCKED_FILE" }, 403, corsHeaders);

    const isEncParam = formData.get("isEncrypted");
    const isEncrypted = isEncParam !== null ? isEncParam === "true" : Boolean(item.isEncrypted);
    const newName = formData.get("name");
    const contentType = isEncrypted
      ? "application/octet-stream"
      : (item.type || file.type || "application/octet-stream");

    await env.BUCKET.put(id, file.stream(), {
      httpMetadata: { contentType }
    });

    if (newName && String(newName).trim()) item.name = String(newName).trim();
    item.size = file.size;
    item.uploadedAt = Date.now();
    item.isEncrypted = isEncrypted;
    if (isEncrypted) item.encAlgo = "AES-256-GCM-PBKDF2";

    await saveDB(env, db);
    return jsonResp({ file: item }, 200, corsHeaders);
  }

  // 13. 重命名
  if (path === "rename" && request.method === "POST") {
    if (requireWriteAuth && !isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const { id, newName } = await request.json().catch(() => ({}));
    const db = await getDB(env);
    const item = db.items.find(i => i.id === id);
    if (!item) return new Response("Not Found", { status: 404, headers: corsHeaders });
    if (isProtectedRecursive(db, item) && !isAuthed) return jsonResp({ error: "LOCKED_FILE" }, 403, corsHeaders);
    item.name = String(newName || item.name).trim();
    await saveDB(env, db);
    return jsonResp({ success: true }, 200, corsHeaders);
  }

  // 14. 移动（检查源项与目标目录权限）
  if (path === "move" && request.method === "POST") {
    if (requireWriteAuth && !isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const { id, targetParentId } = await request.json().catch(() => ({}));
    const db = await getDB(env);
    const item = db.items.find(i => i.id === id);
    if (!item) return new Response("Not Found", { status: 404, headers: corsHeaders });
    if ((isProtectedRecursive(db, item) || (targetParentId !== "root" && isProtectedRecursive(db, targetParentId))) && !isAuthed) {
      return jsonResp({ error: "LOCKED_FILE" }, 403, corsHeaders);
    }
    item.parentId = targetParentId || "root";
    await saveDB(env, db);
    return jsonResp({ success: true }, 200, corsHeaders);
  }

  // 15. 复制（修复：严格检查源文件与目标目录权限，防止越权复制受保护文件）
  if (path === "copy" && request.method === "POST") {
    if (requireWriteAuth && !isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const { id, targetParentId } = await request.json().catch(() => ({}));
    const db = await getDB(env);
    const item = db.items.find(i => i.id === id);
    if (!item) return new Response("Not Found", { status: 404, headers: corsHeaders });
    if ((isProtectedRecursive(db, item) || (targetParentId !== "root" && isProtectedRecursive(db, targetParentId))) && !isAuthed) {
      return jsonResp({ error: "LOCKED_FILE" }, 403, corsHeaders);
    }
    if (!item.isFolder) {
      const newId = crypto.randomUUID();
      const originObj = await env.BUCKET.get(item.id);
      if (originObj) {
        await env.BUCKET.put(newId, originObj.body, {
          httpMetadata: { contentType: item.isEncrypted ? "application/octet-stream" : (item.type || "application/octet-stream") }
        });
      }
      db.items.push({ ...item, id: newId, parentId: targetParentId || "root", uploadedAt: Date.now() });
      await saveDB(env, db);
    }
    return jsonResp({ success: true }, 200, corsHeaders);
  }

  // 16. 删除（需管理员鉴权，递归清理子文件与 R2 对象）
  if (path === "delete" && request.method === "POST") {
    if (!isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const body = await request.json().catch(() => ({}));
    const ids = body.ids || (body.id ? [body.id] : []);
    const db = await getDB(env);

    const toDeleteIds = new Set(ids);
    let queue = [...ids];
    while (queue.length > 0) {
      const curId = queue.shift();
      db.items.filter(i => i.parentId === curId).forEach(c => {
        toDeleteIds.add(c.id);
        if (c.isFolder) queue.push(c.id);
      });
    }
    for (const deleteId of toDeleteIds) {
      const item = db.items.find(i => i.id === deleteId);
      if (item && !item.isFolder) await env.BUCKET.delete(deleteId);
    }
    db.items = db.items.filter(i => !toDeleteIds.has(i.id));
    await saveDB(env, db);
    return jsonResp({ success: true }, 200, corsHeaders);
  }

  // 17. 同步 R2 桶已有未索引对象
  if (path === "sync" && request.method === "GET") {
    if (!isAuthed) return jsonResp({ error: "AUTH_REQUIRED" }, 403, corsHeaders);
    const db = await getDB(env);
    const existingIds = new Set(db.items.map(i => i.id));
    let truncated = true, cursor = undefined, addedCount = 0;

    while (truncated) {
      const list = await env.BUCKET.list({ cursor });
      for (const obj of list.objects) {
        if (obj.key === DB_FILE || existingIds.has(obj.key)) continue;
        const cleanName = obj.key.includes("/") ? obj.key.split("/").pop() : obj.key;
        db.items.push({
          id: obj.key,
          name: cleanName || obj.key,
          parentId: "root",
          isFolder: false,
          size: obj.size,
          type: obj.httpMetadata?.contentType || "application/octet-stream",
          uploadedAt: obj.uploaded ? new Date(obj.uploaded).getTime() : Date.now(),
          isProtected: false
        });
        existingIds.add(obj.key);
        addedCount++;
      }
      truncated = list.truncated;
      cursor = list.cursor;
    }
    await saveDB(env, db);
    return jsonResp({ success: true, addedCount }, 200, corsHeaders);
  }

  return new Response("Not Found", { status: 404, headers: corsHeaders });
}
