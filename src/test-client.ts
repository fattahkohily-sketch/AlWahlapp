import WebSocket from "ws";
import { randomUUID } from "crypto";

const ws = new WebSocket("ws://127.0.0.1:3000/ws", {
  headers: {
    Authorization: "Bearer user-12-token",
  },
});

const fixedClientMsgId = randomUUID();

ws.on("open", () => {
  console.log("Connected to WebSocket server");

  ws.send(
    JSON.stringify({
      type: "message.send",
      request_id: "req-1",
      payload: {
        client_msg_id: fixedClientMsgId,
        conversation_id: 105,
        body: "رسالة اختبار من Termux",
      },
    })
  );

  setTimeout(() => {
    ws.send(
      JSON.stringify({
        type: "message.send",
        request_id: "req-2-dup",
        payload: {
          client_msg_id: fixedClientMsgId,
          conversation_id: 105,
          body: "رسالة اختبار من Termux",
        },
      })
    );
  }, 1000);

  setTimeout(() => {
    ws.send(
      JSON.stringify({
        type: "sync.catchup",
        request_id: "req-3-sync",
        payload: {
          after_message_id: 0,
          limit: 20,
        },
      })
    );
  }, 1500);

  setTimeout(() => {
    ws.close();
    process.exit(0);
  }, 2500);
});

ws.on("message", (data) => {
  console.log("Received:", data.toString("utf8"));
});
