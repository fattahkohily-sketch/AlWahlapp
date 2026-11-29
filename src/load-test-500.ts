import WebSocket from "ws";
import { randomUUID } from "crypto";

const TARGET_URL = process.env.WS_URL || "ws://127.0.0.1:3000/ws";
const TOTAL_CLIENTS = Number(process.env.CLIENTS || 500);
const BATCH_SIZE = Number(process.env.BATCH_SIZE || 50);
const BATCH_DELAY_MS = Number(process.env.BATCH_DELAY_MS || 80);

interface Stats {
  attempted: number;
  connected: number;
  errors: number;
  closed: number;
  syncCompleted: number;
  acksReceived: number;
  latenciesMs: number[];
}

const stats: Stats = {
  attempted: 0,
  connected: 0,
  errors: 0,
  closed: 0,
  syncCompleted: 0,
  acksReceived: 0,
  latenciesMs: [],
};

const sockets: WebSocket[] = [];

function spawnClient(index: number): Promise<void> {
  return new Promise((resolve) => {
    const virtualUserId = 1000 + index;
    const token = `user-${virtualUserId}-token`;
    const url = `${TARGET_URL}?token=${encodeURIComponent(token)}`;
    stats.attempted += 1;

    const ws = new WebSocket(url);
    sockets.push(ws);

    let syncStart = 0;
    let settled = false;

    const done = () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    };

    ws.on("open", () => {
      stats.connected += 1;
      syncStart = performance.now();
      ws.send(
        JSON.stringify({
          type: "sync.catchup",
          request_id: `sync-${virtualUserId}`,
          payload: { after_message_id: 0, limit: 10 },
        })
      );

      // عينة من المستخدمين ترسل رسالة اختبار واحدة
      if (index % 25 === 0) {
        ws.send(
          JSON.stringify({
            type: "message.send",
            request_id: `msg-${virtualUserId}`,
            payload: {
              client_msg_id: randomUUID(),
              conversation_id: 105,
              body: `Load test ping from #${virtualUserId}`,
            },
          })
        );
      }

      done();
    });

    ws.on("message", (raw) => {
      try {
        const msg = JSON.parse(raw.toString("utf8"));
        if (msg.type === "sync.catchup.result") {
          stats.syncCompleted += 1;
          if (syncStart > 0) {
            stats.latenciesMs.push(performance.now() - syncStart);
          }
        } else if (msg.type === "message.ack") {
          stats.acksReceived += 1;
        }
      } catch {
        stats.errors += 1;
      }
    });

    ws.on("error", () => {
      stats.errors += 1;
      done();
    });

    ws.on("close", () => {
      stats.closed += 1;
      done();
    });
  });
}

function printReport() {
  const sorted = [...stats.latenciesMs].sort((a, b) => a - b);
  const avg =
    sorted.length > 0
      ? (sorted.reduce((sum, v) => sum + v, 0) / sorted.length).toFixed(2)
      : "0";
  const p95 =
    sorted.length > 0
      ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))].toFixed(2)
      : "0";

  console.log("\n=== تقرير اختبار الحمل (500 اتصال WebSocket) ===");
  console.log(`المطلوب:          ${TOTAL_CLIENTS}`);
  console.log(`تمت المحاولة:     ${stats.attempted}`);
  console.log(`متصل فعلياً:     ${stats.connected}`);
  console.log(`اكتملت المزامنة: ${stats.syncCompleted}`);
  console.log(`تأكيدات الإرسال: ${stats.acksReceived}`);
  console.log(`أخطاء:            ${stats.errors}`);
  console.log(`متوسط زمن المزامنة: ${avg} ms | P95: ${p95} ms`);
  console.log("==================================================\n");
}

async function main() {
  console.log(`بدء فتح ${TOTAL_CLIENTS} اتصال متزامن على ${TARGET_URL} ...`);

  for (let i = 0; i < TOTAL_CLIENTS; i += BATCH_SIZE) {
    const batch: Promise<void>[] = [];
    const end = Math.min(i + BATCH_SIZE, TOTAL_CLIENTS);
    for (let j = i; j < end; j++) {
      batch.push(spawnClient(j));
    }
    await Promise.all(batch);
    if (end < TOTAL_CLIENTS) {
      await new Promise((r) => setTimeout(r, BATCH_DELAY_MS));
    }
  }

  await new Promise((r) => setTimeout(r, 1500));
  printReport();

  console.log("إغلاق الاتصالات التجريبية...");
  for (const ws of sockets) {
    if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) {
      ws.terminate();
    }
  }
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
