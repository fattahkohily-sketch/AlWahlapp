import Fastify, { FastifyRequest } from "fastify";
import websocket from "@fastify/websocket";
import type { WebSocket } from "ws";
import Database from "better-sqlite3";
import { randomInt, randomUUID } from "crypto";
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

interface SyncCatchupPayload {
  after_message_id: number;
  limit?: number;
}

interface TypingUpdatePayload {
  conversation_id: number;
  is_typing: boolean;
}

interface MessageReadPayload {
  conversation_id: number;
  message_id?: number;
  up_to_message_id?: number;
}

interface MessageRow {
  id: number;
  client_msg_id: string;
  conversation_id: number;
  sender_id: number;
  msg_type: string;
  body: string;
  created_at: string;
}

interface UserRow {
  id: number;
  phone: string;
  session_token: string;
  created_at: string;
}

const PORT = Number(process.env.PORT || 3000);
const OTP_DEV_MODE = process.env.OTP_DEV_MODE !== "false";
const OTP_WEBHOOK_URL = process.env.OTP_WEBHOOK_URL || "";

const dbPath = path.join(process.cwd(), "chat.db");
const db = new Database(dbPath);
db.pragma("journal_mode = WAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    phone TEXT NOT NULL UNIQUE,
    session_token TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS otp_codes (
    phone TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_msg_id TEXT NOT NULL,
    conversation_id INTEGER NOT NULL,
    sender_id INTEGER NOT NULL,
    msg_type TEXT NOT NULL DEFAULT 'text',
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (sender_id, client_msg_id)
  );

  CREATE TABLE IF NOT EXISTS message_reads (
    conversation_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    reader_id INTEGER NOT NULL,
    read_at TEXT NOT NULL,
    PRIMARY KEY (message_id, reader_id)
  );

  CREATE INDEX IF NOT EXISTS idx_messages_id ON messages (id);
  CREATE INDEX IF NOT EXISTS idx_message_reads_conv ON message_reads (conversation_id, message_id);
`);

const seedMembers = db.prepare(`
  INSERT OR IGNORE INTO conversation_members (conversation_id, user_id) VALUES (?, ?)
`);
for (const uid of [12, 27, 45]) {
  seedMembers.run(105, uid);
}

function normalizePhone(rawPhone: string): string | null {
  const cleaned = rawPhone.replace(/[^\d+]/g, "").trim();
  const digitsOnly = cleaned.replace(/\+/g, "");
  if (digitsOnly.length < 7 || digitsOnly.length > 15) {
    return null;
  }
  return `+${digitsOnly}`;
}

async function dispatchOtpExternal(phone: string, code: string): Promise<void> {
  if (!OTP_WEBHOOK_URL) return;
  const response = await fetch(OTP_WEBHOOK_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      phone,
      code,
      message: `رمز التحقق الخاص بك هو: ${code} (صالح لمدة 5 دقائق)`,
    }),
  });
  if (!response.ok) {
    throw new Error(`OTP webhook failed with status ${response.status}`);
  }
}

const activeSocketsByUser = new Map<number, Set<WebSocket>>();

function registerSocket(userId: number, socket: WebSocket) {
  let set = activeSocketsByUser.get(userId);
  if (!set) {
    set = new Set<WebSocket>();
    activeSocketsByUser.set(userId, set);
  }
  set.add(socket);
}

function unregisterSocket(userId: number, socket: WebSocket) {
  const set = activeSocketsByUser.get(userId);
  if (!set) return;
  set.delete(socket);
  if (set.size === 0) {
    activeSocketsByUser.delete(userId);
  }
}

function sendToUser(userId: number, data: WsEnvelope) {
  const sockets = activeSocketsByUser.get(userId);
  if (!sockets) return;
  const raw = JSON.stringify(data);
  for (const sock of sockets) {
    if (sock.readyState === sock.OPEN) {
      sock.send(raw);
    }
  }
}

function broadcastToConversationMembers(
  conversationId: number,
  excludeUserId: number | null,
  data: WsEnvelope
) {
  const members = db
    .prepare(`SELECT user_id FROM conversation_members WHERE conversation_id = ?`)
    .all(conversationId) as { user_id: number }[];

  for (const m of members) {
    if (excludeUserId !== null && m.user_id === excludeUserId) continue;
    sendToUser(m.user_id, data);
  }
}

function sendError(socket: WebSocket, code: string, message: string, requestId?: string) {
  if (socket.readyState === socket.OPEN) {
    socket.send(
      JSON.stringify({
        type: "error",
        request_id: requestId,
        payload: { code, message },
      })
    );
  }
}

function extractToken(req: FastifyRequest): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader?.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  const query = req.query as Record<string, string | undefined>;
  if (query?.token) {
    return query.token.trim();
  }
  return null;
}

const stmtFindUserByToken = db.prepare(`
  SELECT id, phone, session_token, created_at FROM users WHERE session_token = ?
`);

function authenticateRequest(req: FastifyRequest): UserRow | null {
  const token = extractToken(req);
  if (!token) return null;

  const dbUser = stmtFindUserByToken.get(token) as UserRow | undefined;
  if (dbUser) return dbUser;

  const legacyMatch = /^user-(\d+)-token$/.exec(token);
  if (legacyMatch) {
    const uid = Number(legacyMatch[1]);
    return {
      id: uid,
      phone: `user-${uid}`,
      session_token: token,
      created_at: new Date().toISOString(),
    };
  }
  return null;
}

const stmtIsMember = db.prepare(`
  SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?
`);

const stmtInsertOrIgnore = db.prepare(`
  INSERT OR IGNORE INTO messages (client_msg_id, conversation_id, sender_id, msg_type, body, created_at)
  VALUES (?, ?, ?, ?, ?, ?)
`);

const stmtSelectByClientMsgId = db.prepare(`
  SELECT id, client_msg_id, conversation_id, sender_id, msg_type, body, created_at
  FROM messages WHERE sender_id = ? AND client_msg_id = ?
`);

const stmtInsertRead = db.prepare(`
  INSERT OR IGNORE INTO message_reads (conversation_id, message_id, reader_id, read_at)
  VALUES (?, ?, ?, ?)
`);

const saveMessageTx = db.transaction(
  (
    senderId: number,
    clientMsgId: string,
    conversationId: number,
    msgType: string,
    body: string,
    createdAt: string
  ): MessageRow => {
    stmtInsertOrIgnore.run(clientMsgId, conversationId, senderId, msgType, body, createdAt);
    return stmtSelectByClientMsgId.get(senderId, clientMsgId) as MessageRow;
  }
);

function handleSendMessage(
  senderId: number,
  socket: WebSocket,
  envelope: WsEnvelope<SendMessagePayload>
) {
  const { client_msg_id, conversation_id, body, msg_type = "text" } = envelope.payload || {};
  if (!client_msg_id || !conversation_id || typeof body !== "string" || body.trim() === "") {
    return sendError(socket, "INVALID_PAYLOAD", "بيانات الرسالة غير مكتملة", envelope.request_id);
  }

  if (!stmtIsMember.get(conversation_id, senderId)) {
    return sendError(socket, "FORBIDDEN_MEMBER", "لست عضواً في هذه المحادثة", envelope.request_id);
  }

  const record = saveMessageTx(
    senderId,
    client_msg_id,
    conversation_id,
    msg_type,
    body.trim(),
    new Date().toISOString()
  );

  sendToUser(senderId, {
    type: "message.ack",
    request_id: envelope.request_id,
    payload: {
      client_msg_id: record.client_msg_id,
      server_msg_id: record.id,
      conversation_id: record.conversation_id,
      status: "sent",
      created_at: record.created_at,
    },
  });

  broadcastToConversationMembers(conversation_id, senderId, {
    type: "message.new",
    payload: {
      message_id: record.id,
      client_msg_id: record.client_msg_id,
      conversation_id: record.conversation_id,
      sender_id: record.sender_id,
      msg_type: record.msg_type,
      body: record.body,
      created_at: record.created_at,
    },
  });
}

function handleTypingUpdate(
  userId: number,
  socket: WebSocket,
  envelope: WsEnvelope<TypingUpdatePayload>
) {
  const { conversation_id, is_typing } = envelope.payload || {};
  if (!conversation_id || typeof is_typing !== "boolean") {
    return sendError(socket, "INVALID_PAYLOAD", "بيانات حالة الكتابة غير مكتملة", envelope.request_id);
  }

  if (!stmtIsMember.get(conversation_id, userId)) {
    return sendError(socket, "FORBIDDEN_MEMBER", "لست عضواً في هذه المحادثة", envelope.request_id);
  }

  broadcastToConversationMembers(conversation_id, userId, {
    type: "typing.update",
    payload: {
      conversation_id,
      user_id: userId,
      is_typing,
      updated_at: new Date().toISOString(),
    },
  });
}

function handleMessageRead(
  readerId: number,
  socket: WebSocket,
  envelope: WsEnvelope<MessageReadPayload>
) {
  const { conversation_id, message_id, up_to_message_id } = envelope.payload || {};
  const targetMaxId = Number(up_to_message_id ?? message_id);

  if (!conversation_id || Number.isNaN(targetMaxId) || targetMaxId <= 0) {
    return sendError(socket, "INVALID_PAYLOAD", "بيانات قراءة الرسالة غير مكتملة", envelope.request_id);
  }

  if (!stmtIsMember.get(conversation_id, readerId)) {
    return sendError(socket, "FORBIDDEN_MEMBER", "لست عضواً في هذه المحادثة", envelope.request_id);
  }

  const unreadMessages = db
    .prepare(
      `
      SELECT id, sender_id
      FROM messages
      WHERE conversation_id = ? AND id <= ? AND sender_id != ?
      ORDER BY id ASC
    `
    )
    .all(conversation_id, targetMaxId, readerId) as { id: number; sender_id: number }[];

  const readAt = new Date().toISOString();
  const markReadTx = db.transaction(() => {
    for (const msg of unreadMessages) {
      stmtInsertRead.run(conversation_id, msg.id, readerId, readAt);
    }
  });
  markReadTx();

  for (const msg of unreadMessages) {
    sendToUser(msg.sender_id, {
      type: "receipt.update",
      payload: {
        conversation_id,
        message_id: msg.id,
        reader_id: readerId,
        status: "read",
        read_at: readAt,
      },
    });
  }

  sendToUser(readerId, {
    type: "receipt.update",
    request_id: envelope.request_id,
    payload: {
      conversation_id,
      message_id: targetMaxId,
      reader_id: readerId,
      status: "read",
      read_at: readAt,
      marked_count: unreadMessages.length,
    },
  });
}

function handleSyncCatchup(
  userId: number,
  socket: WebSocket,
  envelope: WsEnvelope<SyncCatchupPayload>
) {
  const afterId = Number(envelope.payload?.after_message_id ?? 0);
  const limit = Math.min(Math.max(Number(envelope.payload?.limit ?? 100), 1), 500);

  if (Number.isNaN(afterId) || afterId < 0) {
    return sendError(socket, "INVALID_CURSOR", "قيمة after_message_id غير صالحة", envelope.request_id);
  }

  const rows = db
    .prepare(
      `
      SELECT m.id, m.client_msg_id, m.conversation_id, m.sender_id, m.msg_type, m.body, m.created_at
      FROM messages m
      INNER JOIN conversation_members cm
        ON cm.conversation_id = m.conversation_id AND cm.user_id = ?
      WHERE m.id > ?
      ORDER BY m.id ASC
      LIMIT ?
    `
    )
    .all(userId, afterId, limit) as MessageRow[];

  const lastMessageId = rows.length > 0 ? rows[rows.length - 1].id : afterId;

  socket.send(
    JSON.stringify({
      type: "sync.catchup.result",
      request_id: envelope.request_id,
      payload: {
        messages: rows,
        last_message_id: lastMessageId,
        has_more: rows.length === limit,
      },
    })
  );
}

async function start() {
  const app = Fastify({ logger: true });
  await app.register(websocket);

  const chatHtmlPath = path.join(process.cwd(), "public", "chat.html");

  const serveChatHtml = (
    _req: FastifyRequest,
    reply: {
      type: (t: string) => { send: (b: Buffer) => unknown };
      code: (c: number) => { send: (b: unknown) => unknown };
    }
  ) => {
    if (!fs.existsSync(chatHtmlPath)) {
      return reply.code(404).send({ error: "public/chat.html not found" });
    }
    const htmlContent = fs.readFileSync(chatHtmlPath);
    return reply.type("text/html; charset=utf-8").send(htmlContent);
  };

  app.get("/", serveChatHtml);
  app.get("/chat.html", serveChatHtml);

  app.post("/api/auth/request-otp", async (req, reply) => {
    const body = req.body as { phone?: string } | undefined;
    const phone = normalizePhone(String(body?.phone || ""));
    if (!phone) {
      return reply.code(400).send({ error: "رقم الهاتف غير صالح" });
    }

    const code = String(randomInt(100000, 999999));
    const expiresAt = Date.now() + 5 * 60 * 1000;

    db.prepare(
      `
      INSERT INTO otp_codes (phone, code, expires_at, attempts)
      VALUES (?, ?, ?, 0)
      ON CONFLICT(phone) DO UPDATE SET
        code = excluded.code,
        expires_at = excluded.expires_at,
        attempts = 0
    `
    ).run(phone, code, expiresAt);

    try {
      await dispatchOtpExternal(phone, code);
    } catch (err) {
      app.log.error(err);
      return reply.code(502).send({ error: "تعذر إرسال رمز التحقق عبر المزود الخارجي" });
    }

    app.log.info(`OTP generated for ${phone}: ${code}`);

    return reply.send({
      ok: true,
      phone,
      expires_in_seconds: 300,
      ...(OTP_DEV_MODE ? { dev_otp_code: code } : {}),
    });
  });

  app.post("/api/auth/verify-otp", async (req, reply) => {
    const body = req.body as { phone?: string; code?: string } | undefined;
    const phone = normalizePhone(String(body?.phone || ""));
    const code = String(body?.code || "").trim();

    if (!phone || !/^\d{6}$/.test(code)) {
      return reply.code(400).send({ error: "أدخل رقم هاتف صحيحاً ورمز تحقق من 6 أرقام" });
    }

    const otpRow = db
      .prepare(`SELECT phone, code, expires_at, attempts FROM otp_codes WHERE phone = ?`)
      .get(phone) as { phone: string; code: string; expires_at: number; attempts: number } | undefined;

    if (!otpRow) {
      return reply.code(400).send({ error: "لم يتم طلب رمز تحقق لهذا الرقم" });
    }

    if (Date.now() > otpRow.expires_at) {
      db.prepare(`DELETE FROM otp_codes WHERE phone = ?`).run(phone);
      return reply.code(400).send({ error: "انتهت صلاحية رمز التحقق، اطلب رمزاً جديداً" });
    }

    if (otpRow.attempts >= 5) {
      return reply.code(429).send({ error: "تجاوزت الحد المسموح من المحاولات" });
    }

    if (otpRow.code !== code) {
      db.prepare(`UPDATE otp_codes SET attempts = attempts + 1 WHERE phone = ?`).run(phone);
      return reply.code(401).send({ error: "رمز التحقق غير صحيح" });
    }

    const completeAuthTx = db.transaction((): UserRow => {
      db.prepare(`DELETE FROM otp_codes WHERE phone = ?`).run(phone);

      let user = db
        .prepare(`SELECT id, phone, session_token, created_at FROM users WHERE phone = ?`)
        .get(phone) as UserRow | undefined;

      const newToken = `sess_${randomUUID().replace(/-/g, "")}`;

      if (!user) {
        const createdAt = new Date().toISOString();
        const info = db
          .prepare(`INSERT INTO users (phone, session_token, created_at) VALUES (?, ?, ?)`)
          .run(phone, newToken, createdAt);
        const newId = Number(info.lastInsertRowid);
        seedMembers.run(105, newId);
        user = { id: newId, phone, session_token: newToken, created_at: createdAt };
      } else {
        db.prepare(`UPDATE users SET session_token = ? WHERE id = ?`).run(newToken, user.id);
        seedMembers.run(105, user.id);
        user = { ...user, session_token: newToken };
      }

      return user;
    });

    const user = completeAuthTx();

    return reply.send({
      ok: true,
      access_token: user.session_token,
      user: {
        id: user.id,
        phone: user.phone,
      },
    });
  });

  app.get("/ws", { websocket: true }, (socket, req) => {
    const user = authenticateRequest(req);
    if (!user) {
      socket.close(4001, "Unauthorized");
      return;
    }

    const userId = user.id;
    registerSocket(userId, socket);
    socket.send(
      JSON.stringify({
        type: "connection.ready",
        payload: {
          user_id: userId,
          phone: user.phone,
          session_id: randomUUID(),
          server_time: new Date().toISOString(),
        },
      })
    );

    socket.on("message", (rawBuffer) => {
      let envelope: WsEnvelope;
      try {
        envelope = JSON.parse(rawBuffer.toString("utf8")) as WsEnvelope;
      } catch {
        return sendError(socket, "INVALID_JSON", "صيغة JSON غير صحيحة");
      }

      switch (envelope.type) {
        case "message.send":
          handleSendMessage(userId, socket, envelope as WsEnvelope<SendMessagePayload>);
          break;
        case "typing.update":
          handleTypingUpdate(userId, socket, envelope as WsEnvelope<TypingUpdatePayload>);
          break;
        case "message.read":
          handleMessageRead(userId, socket, envelope as WsEnvelope<MessageReadPayload>);
          break;
        case "sync.catchup":
          handleSyncCatchup(userId, socket, envelope as WsEnvelope<SyncCatchupPayload>);
          break;
        case "ping":
          socket.send(JSON.stringify({ type: "pong", payload: { ts: Date.now() } }));
          break;
        default:
          sendError(socket, "UNKNOWN_EVENT", `حدث غير معروف: ${envelope.type}`, envelope.request_id);
      }
    });

    socket.on("close", () => unregisterSocket(userId, socket));
  });

  await app.listen({ port: PORT, host: "0.0.0.0" });
}

start().catch((err) => {
  console.error(err);
  process.exit(1);
});
