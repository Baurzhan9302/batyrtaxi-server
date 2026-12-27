const { TelegramClient } = require("telegram");
const { StringSession } = require("telegram/sessions");
const { NewMessage } = require("telegram/events");
const { Api } = require("telegram/tl");
const fs = require("fs");

const API_ID = 2040;
const API_HASH = "b18441a1ff607e10a989891a5462e627";
const SESSION = "1ApWapzMBu1Ev10pFL0o8EyzYjcjd9FQHg-0-yZus0N9L5VTSPjdalMkC-D6SsE5VgfDTzt6HFj049IrFRsyqBHFTiNAHKEfXt4EJi3DR6t1IkS3CkAM4jafbICIIRxf_Rc-YKwoLzmdSJBTZyvOqhX3bOLKxnxgoUFL8QzpViiFifYPgiHOHbiihOZoi9y_1KqUhH14Fv0BatKAuMEqswDpCZZnq_Oaqx2MiHPHLp8G4KBYV8oep7WI0tId_7X6x3DU3LNwK3QgHtzchtXuUbQvToqhu3Z3ioUUlQK6SiIkZU6YnTdxWU9wGu2y_bE7uDrlOg_bYqMpYAKgCd2G5fM2sVLM45Gw=";
const SPAM_RE = /(https?:\/\/|www\.|t\.me\/|@[a-zA-Z0-9_]{4,}|\.kz\b|\.ru\b|\.com\b|казино|ставки|заработок|крипта|кредит|займ|продам|сатылады|скидка|акция|требуются|жұмысқа)/i;

(async () => {
  try {
    const groups = JSON.parse(fs.readFileSync("./my_created_groups.json", "utf8"));
    const chatIds = groups.map(g => Number("-100" + g.id));
    const client = new TelegramClient(new StringSession(SESSION), API_ID, API_HASH, { connectionRetries: 5 });
    await client.connect();
    console.log("🛡️ SERVER 24/7 GUARD ACTIVE! Groups:", chatIds.length);

    client.addEventHandler(async (ev) => {
      try {
        const msg = ev.message;
        if (!msg || msg.out) return;
        const cid = Number(msg.chatId);
        if (!chatIds.includes(cid)) return;
        const txt = msg.message || "";
        const isSpam = Boolean(msg.fwdFrom) || Boolean(msg.media) || SPAM_RE.test(txt) || txt.startsWith("/");
        if (isSpam) {
          await client.deleteMessages(cid, [msg.id], { revoke: true });
          if (msg.senderId) {
            await client.invoke(new Api.channels.EditBanned({
              channel: cid,
              participant: msg.senderId,
              bannedRights: new Api.ChatBannedRights({ untilDate: Math.floor(Date.now() / 1000) + 86400, sendMessages: true })
            }));
          }
          console.log("🚫 Deleted & Muted:", txt.slice(0, 30));
        }
      } catch (_) {}
    }, new NewMessage({}));
  } catch (e) {
    console.error("Guard err:", e.message);
  }
})();
