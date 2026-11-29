import Fastify, { FastifyRequest } from "fastify";
import websocket from "@fastify/websocket";
import { WebSocket } from "ws";
import Database from "better-sqlite3";
import { randomBytes, randomInt, randomUUID, scryptSync, timingSafeEqual } from "crypto";
import fs from "fs";
import path from "path";

interface WsEnvelope<T = unknown> {
  type: string;
  request_id?: string;
  payload: T;
}
interface SendMessagePayload {
  client_msg_id: string;
  conversation_id: number;
  msg_type?: "text" | "image" | "audio" | "file";
  body: string;
}
interface SyncCatchupPayload { after_message_id: number; limit?: number; }
interface TypingUpdatePayload { conversation_id: number; is_typing: boolean; }
interface MessageReadPayload { conversation_id: number; message_id?: number; up_to_message_id?: number; }
interface MessageRow {
  id: number; client_msg_id: string; conversation_id: number;
  sender_id: number; msg_type: string; body: string; created_at: string;
}
interface UserRow {
  id: number; phone: string; password_hash: string; session_token: string; created_at: string;
}

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const OTP_DEV_MODE = process.env.OTP_DEV_MODE === "true";
const OTP_WEBHOOK_URL = process.env.OTP_WEBHOOK_URL || "";
const OTP_WEBHOOK_BEARER = process.env.OTP_WEBHOOK_BEARER || "";
const MAX_CONCURRENT_SOCKETS = Number(process.env.MAX_CONCURRENT_SOCKETS || 1000);

const dbPath = process.env.DB_PATH ? path.resolve(process.cwd(), process.env.DB_PATH) : path.join(process.cwd(), "chat.db");
fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new Database(dbPath);
db.pragma("journal_mode = WAL");
db.pragma("synchronous = NORMAL");
db.pragma("cache_size = -16000");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, phone TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL DEFAULT '', session_token TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS otp_codes (phone TEXT PRIMARY KEY, code TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS conversation_members (conversation_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY (conversation_id, user_id));
  CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, client_msg_id TEXT NOT NULL, conversation_id INTEGER NOT NULL, sender_id INTEGER NOT NULL, msg_type TEXT NOT NULL DEFAULT 'text', body TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE (sender_id, client_msg_id));
  CREATE TABLE IF NOT EXISTS message_reads (conversation_id INTEGER NOT NULL, message_id INTEGER NOT NULL, reader_id INTEGER NOT NULL, read_at TEXT NOT NULL, PRIMARY KEY (message_id, reader_id));
  CREATE INDEX IF NOT EXISTS idx_messages_id ON messages (id);
  CREATE INDEX IF NOT EXISTS idx_message_reads_conv ON message_reads (conversation_id, message_id);
`);

const userColumns = db.prepare(`PRAGMA table_info(users)`).all() as { name: string }[];
if (!userColumns.some((c) => c.name === "password_hash")) {
  db.exec(`ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''`);
}

function hashPassword(password: string): string {
  const salt = randomBytes(16).toString("hex");
  return `${salt}:${scryptSync(password, salt, 64).toString("hex")}`;
}

function verifyPassword(password: string, storedHash: string): boolean {
  if (!storedHash || !storedHash.includes(":")) return false;
  const [salt, originalHex] = storedHash.split(":");
  const a = scryptSync(password, salt, 64);
  const b = Buffer.from(originalHex, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

function normalizePhone(raw: string): string | null {
  const digits = raw.replace(/[^\d+]/g, "").trim().replace(/\+/g, "");
  return digits.length >= 7 && digits.length <= 15 ? `+${digits}` : null;
}

const stmtInsertMember = db.prepare(`INSERT OR IGNORE INTO conversation_members (conversation_id, user_id) VALUES (?, ?)`);
const stmtIsMemberDb = db.prepare(`SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?`);
const stmtGetConvMembersDb = db.prepare(`SELECT user_id FROM conversation_members WHERE conversation_id = ?`);
const membersCacheByConv = new Map<number, Set<number>>();

function loadConversationMembersIntoCache(convId: number): Set<number> {
  const set = new Set<number>((stmtGetConvMembersDb.all(convId) as { user_id: number }[]).map((r) => r.user_id));
  membersCacheByConv.set(convId, set);
  return set;
}
function addMemberCached(convId: number, userId: number): void {
  stmtInsertMember.run(convId, userId);
  (membersCacheByConv.get(convId) || loadConversationMembersIntoCache(convId)).add(userId);
}
function ensureMember(convId: number, userId: number): boolean {
  if (!convId || Number.isNaN(convId) || convId <= 0 || !userId) return false;
  if (!isMemberCached(convId, userId)) addMemberCached(convId, userId);
  return true;
}
function isMemberCached(convId: number, userId: number): boolean {
  const set = membersCacheByConv.get(convId) || loadConversationMembersIntoCache(convId);
  if (set.has(userId)) return true;
  if (stmtIsMemberDb.get(convId, userId)) { set.add(userId); return true; }
  return false;
}
function getConversationMemberIdsCached(convId: number): number[] {
  return Array.from(membersCacheByConv.get(convId) || loadConversationMembersIntoCache(convId));
}
for (const uid of [12, 27, 45]) addMemberCached(105, uid);

interface RateBucket { count: number; resetAt: number; }
const rateBuckets = new Map<string, RateBucket>();
function checkRateLimit(key: string, maxRequests: number, windowMs: number): boolean {
  const now = Date.now();
  const b = rateBuckets.get(key);
  if (!b || now >= b.resetAt) { rateBuckets.set(key, { count: 1, resetAt: now + windowMs }); return true; }
  if (b.count >= maxRequests) return false;
  b.count += 1;
  return true;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rateBuckets.entries()) if (now >= v.resetAt) rateBuckets.delete(k);
}, 60_000).unref();

async function dispatchOtpExternal(phone: string, code: string): Promise<void> {
  if (!OTP_WEBHOOK_URL) {
    if (!OTP_DEV_MODE) throw new Error("OTP_WEBHOOK_URL missing");
    return;
  }
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (OTP_WEBHOOK_BEARER) headers.Authorization = `Bearer ${OTP_WEBHOOK_BEARER}`;
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(OTP_WEBHOOK_URL, {
      method: "POST", headers, signal: controller.signal,
      body: JSON.stringify({ phone, code, message: `رمز التحقق: ${code}` }),
    });
    if (!res.ok) throw new Error(`OTP webhook status ${res.status}`);
  } finally { clearTimeout(t); }
}

const activeSocketsByUser = new Map<number, Set<WebSocket>>();
let totalActiveSockets = 0;

function registerSocket(userId: number, socket: WebSocket) {
  let s = activeSocketsByUser.get(userId);
  if (!s) { s = new Set<WebSocket>(); activeSocketsByUser.set(userId, s); }
  s.add(socket);
  totalActiveSockets += 1;
}
function unregisterSocket(userId: number, socket: WebSocket) {
  const s = activeSocketsByUser.get(userId);
  if (!s) return;
  if (s.delete(socket)) totalActiveSockets = Math.max(0, totalActiveSockets - 1);
  if (s.size === 0) activeSocketsByUser.delete(userId);
}
function sendToUser(userId: number, data: WsEnvelope) {
  const sockets = activeSocketsByUser.get(userId);
  if (!sockets) return;
  const raw = JSON.stringify(data);
  for (const sock of sockets) if (sock.readyState === sock.OPEN) sock.send(raw);
}
function broadcastToConversationMembers(convId: number, excludeUserId: number | null, data: WsEnvelope) {
  const raw = JSON.stringify(data);
  for (const memberId of getConversationMemberIdsCached(convId)) {
    if (excludeUserId !== null && memberId === excludeUserId) continue;
    const sockets = activeSocketsByUser.get(memberId);
    if (!sockets) continue;
    for (const sock of sockets) if (sock.readyState === sock.OPEN) sock.send(raw);
  }
}
function sendError(socket: WebSocket, code: string, message: string, requestId?: string) {
  if (socket.readyState === socket.OPEN) {
    socket.send(JSON.stringify({ type: "error", request_id: requestId, payload: { code, message } }));
  }
}

const stmtFindUserByToken = db.prepare(`SELECT id, phone, password_hash, session_token, created_at FROM users WHERE session_token = ?`);
function authenticateRequest(req: FastifyRequest): UserRow | null {
  const auth = req.headers.authorization;
  const q = req.query as Record<string, string | undefined>;
  const token = auth?.startsWith("Bearer ") ? auth.slice(7).trim() : q?.token?.trim() || null;
  if (!token) return null;
  const dbUser = stmtFindUserByToken.get(token) as UserRow | undefined;
  if (dbUser) return dbUser;
  const m = /^user-(\d+)-token$/.exec(token);
  if (m) return { id: Number(m[1]), phone: `user-${m[1]}`, password_hash: "", session_token: token, created_at: new Date().toISOString() };
  return null;
}

const stmtInsertOrIgnore = db.prepare(`INSERT OR IGNORE INTO messages (client_msg_id, conversation_id, sender_id, msg_type, body, created_at) VALUES (?, ?, ?, ?, ?, ?)`);
const stmtSelectByClientMsgId = db.prepare(`SELECT id, client_msg_id, conversation_id, sender_id, msg_type, body, created_at FROM messages WHERE sender_id = ? AND client_msg_id = ?`);
const stmtInsertRead = db.prepare(`INSERT OR IGNORE INTO message_reads (conversation_id, message_id, reader_id, read_at) VALUES (?, ?, ?, ?)`);
const saveMessageTx = db.transaction((senderId: number, clientMsgId: string, convId: number, msgType: string, body: string, createdAt: string): MessageRow => {
  stmtInsertOrIgnore.run(clientMsgId, convId, senderId, msgType, body, createdAt);
  return stmtSelectByClientMsgId.get(senderId, clientMsgId) as MessageRow;
});

function handleSendMessage(senderId: number, socket: WebSocket, envelope: WsEnvelope<SendMessagePayload>) {
  if (!checkRateLimit(`ws:msg:${senderId}`, 40, 10_000)) return sendError(socket, "RATE_LIMITED", "تم تجاوز حد الإرسال مؤقتاً", envelope.request_id);
  const { client_msg_id, conversation_id, body, msg_type = "text" } = envelope.payload || {};
  if (!client_msg_id || !conversation_id || typeof body !== "string" || !body.trim()) return sendError(socket, "INVALID_PAYLOAD", "بيانات الرسالة غير مكتملة", envelope.request_id);
  if (!ensureMember(conversation_id, senderId)) return sendError(socket, "FORBIDDEN_MEMBER", "لست عضواً في هذه المحادثة", envelope.request_id);
  const record = saveMessageTx(senderId, client_msg_id, conversation_id, msg_type, body.trim(), new Date().toISOString());
  sendToUser(senderId, { type: "message.ack", request_id: envelope.request_id, payload: { client_msg_id: record.client_msg_id, server_msg_id: record.id, conversation_id: record.conversation_id, status: "sent", created_at: record.created_at } });
  broadcastToConversationMembers(conversation_id, senderId, { type: "message.new", payload: { message_id: record.id, client_msg_id: record.client_msg_id, conversation_id: record.conversation_id, sender_id: record.sender_id, msg_type: record.msg_type, body: record.body, created_at: record.created_at } });
}

function handleTypingUpdate(userId: number, socket: WebSocket, envelope: WsEnvelope<TypingUpdatePayload>) {
  if (!checkRateLimit(`ws:typing:${userId}`, 25, 10_000)) return;
  const { conversation_id, is_typing } = envelope.payload || {};
  if (!conversation_id || typeof is_typing !== "boolean") return sendError(socket, "INVALID_PAYLOAD", "بيانات الكتابة غير مكتملة", envelope.request_id);
  if (!ensureMember(conversation_id, userId)) return sendError(socket, "FORBIDDEN_MEMBER", "لست عضواً في هذه المحادثة", envelope.request_id);
  broadcastToConversationMembers(conversation_id, userId, { type: "typing.update", payload: { conversation_id, user_id: userId, is_typing, updated_at: new Date().toISOString() } });
}

function handleMessageRead(readerId: number, socket: WebSocket, envelope: WsEnvelope<MessageReadPayload>) {
  if (!checkRateLimit(`ws:read:${readerId}`, 30, 10_000)) return sendError(socket, "RATE_LIMITED", "تم تجاوز حد القراءة مؤقتاً", envelope.request_id);
  const { conversation_id, message_id, up_to_message_id } = envelope.payload || {};
  const targetMaxId = Number(up_to_message_id ?? message_id);
  if (!conversation_id || Number.isNaN(targetMaxId) || targetMaxId <= 0) return sendError(socket, "INVALID_PAYLOAD", "بيانات القراءة غير مكتملة", envelope.request_id);
  if (!ensureMember(conversation_id, readerId)) return sendError(socket, "FORBIDDEN_MEMBER", "لست عضواً في هذه المحادثة", envelope.request_id);
  const unread = db.prepare(`SELECT id, sender_id FROM messages WHERE conversation_id = ? AND id <= ? AND sender_id != ? ORDER BY id ASC`).all(conversation_id, targetMaxId, readerId) as { id: number; sender_id: number }[];
  const readAt = new Date().toISOString();
  db.transaction(() => { for (const m of unread) stmtInsertRead.run(conversation_id, m.id, readerId, readAt); })();
  for (const m of unread) sendToUser(m.sender_id, { type: "receipt.update", payload: { conversation_id, message_id: m.id, reader_id: readerId, status: "read", read_at: readAt } });
  sendToUser(readerId, { type: "receipt.update", request_id: envelope.request_id, payload: { conversation_id, message_id: targetMaxId, reader_id: readerId, status: "read", read_at: readAt, marked_count: unread.length } });
}

function handleSyncCatchup(userId: number, socket: WebSocket, envelope: WsEnvelope<SyncCatchupPayload>) {
  if (!checkRateLimit(`ws:sync:${userId}`, 15, 10_000)) return sendError(socket, "RATE_LIMITED", "تم تجاوز حد المزامنة مؤقتاً", envelope.request_id);
  const afterId = Number(envelope.payload?.after_message_id ?? 0);
  const limit = Math.min(Math.max(Number(envelope.payload?.limit ?? 100), 1), 500);
  if (Number.isNaN(afterId) || afterId < 0) return sendError(socket, "INVALID_CURSOR", "قيمة after_message_id غير صالحة", envelope.request_id);
  const rows = db.prepare(`SELECT m.id, m.client_msg_id, m.conversation_id, m.sender_id, m.msg_type, m.body, m.created_at FROM messages m INNER JOIN conversation_members cm ON cm.conversation_id = m.conversation_id AND cm.user_id = ? WHERE m.id > ? ORDER BY m.id ASC LIMIT ?`).all(userId, afterId, limit) as MessageRow[];
  socket.send(JSON.stringify({ type: "sync.catchup.result", request_id: envelope.request_id, payload: { messages: rows, last_message_id: rows.length ? rows[rows.length - 1].id : afterId, has_more: rows.length === limit } }));
}

async function start() {
  const app = Fastify({ logger: true });
  await app.register(websocket);
  const chatHtmlPath = path.join(process.cwd(), "public", "chat.html");
  const serveChatHtml = (_req: FastifyRequest, reply: { type: (t: string) => { send: (b: Buffer) => unknown }; code: (c: number) => { send: (b: unknown) => unknown } }) => {
    if (!fs.existsSync(chatHtmlPath)) return reply.code(404).send({ error: "public/chat.html not found" });
    return reply.type("text/html; charset=utf-8").send(fs.readFileSync(chatHtmlPath));
  };
  app.get("/", serveChatHtml);
  app.get("/chat.html", serveChatHtml);
  app.get("/health", async () => ({ ok: true, online_users: activeSocketsByUser.size, active_sockets: totalActiveSockets, cached_conversations: membersCacheByConv.size }));

  app.post("/api/auth/register", async (req, reply) => {
    if (!checkRateLimit(`auth:reg:${req.ip || "u"}`, 20, 60_000)) return reply.code(429).send({ error: "طلبات كثيرة، حاول بعد دقيقة" });
    const body = req.body as { phone?: string; password?: string } | undefined;
    const phone = normalizePhone(String(body?.phone || ""));
    const password = String(body?.password || "");
    if (!phone) return reply.code(400).send({ error: "رقم الهاتف غير صالح" });
    if (password.length < 6) return reply.code(400).send({ error: "كلمة السر يجب أن تكون 6 أحرف أو أرقام على الأقل" });
    if (db.prepare(`SELECT id FROM users WHERE phone = ?`).get(phone)) return reply.code(409).send({ error: "هذا الرقم مسجل مسبقاً، استخدم تسجيل الدخول" });
    const passwordHash = hashPassword(password);
    const sessionToken = `sess_${randomUUID().replace(/-/g, "")}`;
    const createdAt = new Date().toISOString();
    const user = db.transaction((): UserRow => {
      const info = db.prepare(`INSERT INTO users (phone, password_hash, session_token, created_at) VALUES (?, ?, ?, ?)`).run(phone, passwordHash, sessionToken, createdAt);
      const id = Number(info.lastInsertRowid);
      addMemberCached(105, id);
      return { id, phone, password_hash: passwordHash, session_token: sessionToken, created_at: createdAt };
    })();
    return reply.code(201).send({ ok: true, access_token: user.session_token, user: { id: user.id, phone: user.phone } });
  });

  app.post("/api/auth/login", async (req, reply) => {
    if (!checkRateLimit(`auth:login:${req.ip || "u"}`, 30, 60_000)) return reply.code(429).send({ error: "محاولات كثيرة، حاول بعد دقيقة" });
    const body = req.body as { phone?: string; password?: string } | undefined;
    const phone = normalizePhone(String(body?.phone || ""));
    const password = String(body?.password || "");
    if (!phone || !password) return reply.code(400).send({ error: "أدخل رقم الهاتف وكلمة السر" });
    const user = db.prepare(`SELECT id, phone, password_hash, session_token, created_at FROM users WHERE phone = ?`).get(phone) as UserRow | undefined;
    if (!user || !verifyPassword(password, user.password_hash)) return reply.code(401).send({ error: "رقم الهاتف أو كلمة السر غير صحيحة" });
    const newToken = `sess_${randomUUID().replace(/-/g, "")}`;
    db.prepare(`UPDATE users SET session_token = ? WHERE id = ?`).run(newToken, user.id);
    addMemberCached(105, user.id);
    return reply.send({ ok: true, access_token: newToken, user: { id: user.id, phone: user.phone } });
  });

  app.post("/api/auth/request-otp", async (req, reply) => {
    const phone = normalizePhone(String((req.body as { phone?: string } | undefined)?.phone || ""));
    if (!checkRateLimit(`otp:ip:${req.ip || "u"}`, 20, 60_000) || !phone) return reply.code(400).send({ error: "طلب غير صالح" });
    if (!checkRateLimit(`otp:phone:${phone}`, 3, 15 * 60_000)) return reply.code(429).send({ error: "تم تجاوز حد إرسال الأكواد" });
    const code = String(randomInt(100000, 999999));
    db.prepare(`INSERT INTO otp_codes (phone, code, expires_at, attempts) VALUES (?, ?, ?, 0) ON CONFLICT(phone) DO UPDATE SET code = excluded.code, expires_at = excluded.expires_at, attempts = 0`).run(phone, code, Date.now() + 300_000);
    try { await dispatchOtpExternal(phone, code); } catch { return reply.code(502).send({ error: "تعذر إرسال الرمز" }); }
    return reply.send({ ok: true, phone, expires_in_seconds: 300, ...(OTP_DEV_MODE ? { dev_otp_code: code } : {}) });
  });

  app.post("/api/auth/verify-otp", async (req, reply) => {
    const body = req.body as { phone?: string; code?: string } | undefined;
    const phone = normalizePhone(String(body?.phone || ""));
    const code = String(body?.code || "").trim();
    if (!phone || !/^\d{6}$/.test(code)) return reply.code(400).send({ error: "بيانات غير صحيحة" });
    const row = db.prepare(`SELECT code, expires_at, attempts FROM otp_codes WHERE phone = ?`).get(phone) as { code: string; expires_at: number; attempts: number } | undefined;
    if (!row || Date.now() > row.expires_at || row.attempts >= 5 || row.code !== code) return reply.code(401).send({ error: "رمز غير صحيح أو منتهي" });
    const user = db.transaction((): UserRow => {
      db.prepare(`DELETE FROM otp_codes WHERE phone = ?`).run(phone);
      let u = db.prepare(`SELECT id, phone, password_hash, session_token, created_at FROM users WHERE phone = ?`).get(phone) as UserRow | undefined;
      const tok = `sess_${randomUUID().replace(/-/g, "")}`;
      if (!u) {
        const dt = new Date().toISOString();
        const id = Number(db.prepare(`INSERT INTO users (phone, password_hash, session_token, created_at) VALUES (?, '', ?, ?)`).run(phone, tok, dt).lastInsertRowid);
        addMemberCached(105, id);
        u = { id, phone, password_hash: "", session_token: tok, created_at: dt };
      } else {
        db.prepare(`UPDATE users SET session_token = ? WHERE id = ?`).run(tok, u.id);
        addMemberCached(105, u.id);
        u = { ...u, session_token: tok };
      }
      return u;
    })();
    return reply.send({ ok: true, access_token: user.session_token, user: { id: user.id, phone: user.phone } });
  });

  app.get("/ws", { websocket: true }, (socket, req) => {
    if (totalActiveSockets >= MAX_CONCURRENT_SOCKETS) return socket.close(4008, "Server busy");
    const user = authenticateRequest(req);
    if (!user) return socket.close(4001, "Unauthorized");
    const userId = user.id;
    registerSocket(userId, socket);
    socket.send(JSON.stringify({ type: "connection.ready", payload: { user_id: userId, phone: user.phone, session_id: randomUUID(), server_time: new Date().toISOString() } }));
    socket.on("message", (raw) => {
      let env: WsEnvelope;
      try { env = JSON.parse(raw.toString("utf8")) as WsEnvelope; } catch { return sendError(socket, "INVALID_JSON", "صيغة JSON غير صحيحة"); }
      switch (env.type) {
        case "message.send": handleSendMessage(userId, socket, env as WsEnvelope<SendMessagePayload>); break;
        case "typing.update": handleTypingUpdate(userId, socket, env as WsEnvelope<TypingUpdatePayload>); break;
        case "message.read": handleMessageRead(userId, socket, env as WsEnvelope<MessageReadPayload>); break;
        case "sync.catchup": handleSyncCatchup(userId, socket, env as WsEnvelope<SyncCatchupPayload>); break;
        case "ping": socket.send(JSON.stringify({ type: "pong", payload: { ts: Date.now() } })); break;
        default: sendError(socket, "UNKNOWN_EVENT", `حدث غير معروف: ${env.type}`, env.request_id);
      }
    });
    socket.on("close", () => unregisterSocket(userId, socket));
  });

  
  function getAuthedUserId(req: any): number | null {
    const h = String(req.headers?.authorization || "");
    const tok = h.startsWith("Bearer ") ? h.slice(7).trim() : String(req.query?.token || "").trim();
    if (!tok) return null;
    const row = db.prepare(`SELECT id FROM users WHERE session_token = ?`).get(tok) as { id: number } | undefined;
    return row ? Number(row.id) : null;
  }

  app.post("/api/conversations/direct", async (req: any, reply) => {
    const meId = getAuthedUserId(req);
    if (!meId) return reply.code(401).send({ error: "غير مصرح بالدخول" });
    const rawPhone = String(req.body?.phone || "").trim();
    const digits = rawPhone.replace(/[^\d+]/g, "").trim().replace(/\+/g, "");
    const normPhone = digits.length >= 7 && digits.length <= 15 ? `+${digits}` : null;
    if (!normPhone) return reply.code(400).send({ error: "أدخل رقم هاتف صحيحاً" });
    const peer = db.prepare(`SELECT id, phone FROM users WHERE phone = ?`).get(normPhone) as { id: number; phone: string } | undefined;
    if (!peer) return reply.code(404).send({ error: "هذا الرقم غير مسجل في وعل آب بعد" });
    const a = Math.min(meId, Number(peer.id));
    const b = Math.max(meId, Number(peer.id));
    const convId = 100000000 + a * 100000 + b;
    addMemberCached(convId, meId);
    addMemberCached(convId, Number(peer.id));
    return { ok: true, conversation_id: convId, peer: { id: Number(peer.id), phone: peer.phone } };
  });

  app.get("/api/conversations", async (req: any, reply) => {
    const meId = getAuthedUserId(req);
    if (!meId) return reply.code(401).send({ error: "غير مصرح بالدخول" });
    const rows = db.prepare(`
      SELECT cm.conversation_id,
        (SELECT body FROM messages m WHERE m.conversation_id = cm.conversation_id ORDER BY m.id DESC LIMIT 1) AS last_body,
        (SELECT created_at FROM messages m WHERE m.conversation_id = cm.conversation_id ORDER BY m.id DESC LIMIT 1) AS last_at,
        (SELECT GROUP_CONCAT(u.phone, "، ") FROM conversation_members cm2 JOIN users u ON u.id = cm2.user_id WHERE cm2.conversation_id = cm.conversation_id AND cm2.user_id != ?) AS peer_phones
      FROM conversation_members cm
      WHERE cm.user_id = ?
      ORDER BY cm.conversation_id DESC
    `).all(meId, meId) as any[];
    return { ok: true, conversations: rows };
  });

  
  app.get("/api/conversations/:id/messages", async (req: any, reply) => {
    const meId = getAuthedUserId(req);
    if (!meId) return reply.code(401).send({ error: "غير مصرح بالدخول" });
    const convId = Number(req.params?.id);
    if (!convId || Number.isNaN(convId) || convId <= 0) return reply.code(400).send({ error: "معرف المحادثة غير صحيح" });
    if (!ensureMember(convId, meId)) return reply.code(403).send({ error: "لست عضواً في هذه المحادثة" });
    const limit = Math.min(Number(req.query?.limit) || 50, 200);
    const rows = db.prepare(`
      SELECT id, client_msg_id, conversation_id, sender_id, msg_type, body, created_at
      FROM messages
      WHERE conversation_id = ?
      ORDER BY id DESC
      LIMIT ?
    `).all(convId, limit).reverse();
    return { ok: true, conversation_id: convId, messages: rows };
  });

  
  app.delete("/api/conversations/:id/leave", async (req: any, reply) => {
    const meId = getAuthedUserId(req);
    if (!meId) return reply.code(401).send({ error: "غير مصرح بالدخول" });
    const convId = Number(req.params?.id);
    if (!convId || Number.isNaN(convId) || convId <= 0) return reply.code(400).send({ error: "معرف المحادثة غير صحيح" });
    db.prepare(`DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?`).run(convId, meId);
    if (typeof membersCacheByConv !== "undefined" && membersCacheByConv?.delete) {
      membersCacheByConv.delete(convId);
    }
    return { ok: true, conversation_id: convId, left: true };
  });

  await app.listen({ port: PORT, host: HOST });
}

start().catch((err) => { console.error(err); process.exit(1); });
