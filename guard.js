const { TelegramClient } = require("telegram");
const { StringSession } = require("telegram/sessions");
const { NewMessage } = require("telegram/events");
const { Api } = require("telegram/tl");
const fs = require("fs");

const API_ID = 2040;
const API_HASH = "b18441a1ff607e10a989891a5462e627";
const SESSION = "1ApWapzMBu1Ev10pFL0o8EyzYjcjd9FQHg-0-yZus0N9L5VTSPjdalMkC-D6SsE5VgfDTzt6HFj049IrFRsyqBHFTiNAHKEfXt4EJi3DR6t1IkS3CkAM4jafbICIIRxf_Rc-YKwoLzmdSJBTZyvOqhX3bOLKxnxgoUFL8QzpViiFifYPgiHOHbiihOZoi9y_1KqUhH14Fv0BatKAuMEqswDpCZZnq_Oaqx2MiHPHLp8G4KBYV8oep7WI0tId_7X6x3DU3LNwK3QgHtzchtXuUbQvToqhu3Z3ioUUlQK6SiIkZU6YnTdxWU9wGu2y_bE7uDrlOg_bYqMpYAKgCd2G5fM2sVLM45Gw=";
const SPAM_RE = /(https?:\/\/|www\.|t\.me\/|@[a-zA-Z0-9_]{4,}|\.kz\b|\.ru\b|\.com\b|казино|ставки|заработок|крипта|кредит|займ|продам|сатылады|скидка|акция|требуются|жұмысқа)/i;
const DRIVER_SKIP = /(аламын|алам|бос орын|мест|орын бар|выезжаю|шыгамын|берем|кутемин|такси бар|боспын|свободен)/i;
const PHONE_RE = /(?<!\d)(?:\+?7|8)[\s\-\(\.]*7\d{2}[\s\-\)\.]*\d{3}[\s\-\.]*\d{2}[\s\-\.]*\d{2}(?!\d)/;

let blacklist = {};
try { blacklist = JSON.parse(fs.readFileSync("./blacklist.json", "utf8")); } catch (_) {}
const recentOrders = new Set();

function normPhone(raw) {
  const d = (raw || "").replace(/\D/g, "");
  if (d.length === 11 && d.startsWith("8")) return "+7" + d.slice(1);
  if (d.length === 11 && d.startsWith("7")) return "+" + d;
  return "";
}

function pickTargetGroup(txt, groups) {
  const t = txt.toLowerCase().replace(/қ/g,"к").replace(/ғ/g,"г").replace(/ң/g,"н").replace(/ү/g,"у").replace(/ұ/g,"у").replace(/ө/g,"о").replace(/ә/g,"а").replace(/і/g,"и");
  const findG = (kw) => groups.find(g => g.title.toLowerCase().includes(kw));
  if (/передача|посылка|пакет|зат/.test(t)) return findG("передача") || groups[0];
  if (/жанаозен|озен/.test(t)) return findG("жаңаөзен") || groups[0];
  if (/бейнеу|шетпе|курык/.test(t)) return findG("бейнеу") || groups[0];
  if (/кызылтобе|кызыл тобе/.test(t)) return /батыр/.test(t) ? findG("қызылтөбе ↔ батыр") : findG("қызылтөбе ↔ ақтау");
  if (/мангышлак|мунайлы/.test(t)) return /батыр/.test(t) ? findG("маңғышлақ ↔ батыр") : findG("маңғышлақ ↔ ақтау");
  if (/баскудык/.test(t)) return findG("басқұдық");
  if (/атамекен/.test(t)) return findG("атамекен");
  if (/даулет/.test(t)) return findG("дәулет");
  if (/баянды/.test(t)) return findG("баянды");
  if (/бесшокы/.test(t)) return findG("бесшоқы");
  if (/автодром/.test(t)) return findG("автодром");
  if (/батыр/.test(t) && /кала|актау|мкр|\b\d{1,2}\b/.test(t)) return findG("батыр ↔ ақтау") || groups[0];
  if (/батыр/.test(t)) return findG("батыр ауыл") || groups[0];
  return findG("ақтау қала") || groups[0];
}

(async () => {
  try {
    const groups = JSON.parse(fs.readFileSync("./my_created_groups.json", "utf8"));
    const myIds = new Set();
    groups.forEach(g => {
      const raw = String(g.id).replace(/^-100/, "");
      myIds.add(raw);
      myIds.add("-100" + raw);
    });
    const client = new TelegramClient(new StringSession(SESSION), API_ID, API_HASH, { connectionRetries: 5 });
    await client.connect();
    console.log("🛡️ GUARD + ALL-20 BROADCAST + AGGREGATOR + BLACKLIST ACTIVE!");

    setInterval(async () => {
      try {
        if (!fs.existsSync("./web_queue.json")) return;
        const q = JSON.parse(fs.readFileSync("./web_queue.json", "utf8"));
        if (!q.length) return;
        fs.writeFileSync("./web_queue.json", "[]");
        for (const item of q) {
          const msgText = `⚡ ЖАҢА ТАПСЫРЫС (${item.tgName || "Клиент"}):\n📍 ${item.from} ➔ ${item.to}\n📝 ${item.note || "-"}\n📞 ${item.phone}`;
          for (const g of groups) {
            try {
              await client.sendMessage(Number("-100" + g.id), { message: msgText });
              await new Promise(r => setTimeout(r, 350));
            } catch (_) {}
          }
        }
      } catch (_) {}
    }, 2000);

    client.addEventHandler(async (ev) => {
      try {
        const msg = ev.message;
        if (!msg) return;
        const rawCid = String(msg.chatId || (msg.peerId && (msg.peerId.channelId || msg.peerId.chatId)) || "").replace(/^-100/, ""); const cid = Number("-100" + rawCid);
        const txt = msg.message || "";

        if (rawCid && myIds.has(rawCid)) {
          if (txt.startsWith("/ban ")) {
            const parts = txt.split(/\s+/);
            const ph = normPhone(parts[1]);
            if (ph) {
              blacklist[ph] = parts.slice(2).join(" ") || "Тапсырыстан бас тартқан";
              fs.writeFileSync("./blacklist.json", JSON.stringify(blacklist, null, 2));
              await client.sendMessage(cid, { message: `🚫 ${ph} ҚАРА ТІЗІМГЕ ЕНГІЗІЛДІ! (${blacklist[ph]})` });
            }
            return;
          }
          if (!msg.out && (Boolean(msg.fwdFrom) || Boolean(msg.media) || SPAM_RE.test(txt) || txt.startsWith("/"))) {
            await msg.delete();
            if (msg.senderId) {
              await client.invoke(new Api.channels.EditBanned({
                channel: cid, participant: msg.senderId,
                bannedRights: new Api.ChatBannedRights({ untilDate: Math.floor(Date.now()/1000) + 86400, sendMessages: true })
              }));
            }
            return;
          }
          const mPh = txt.match(PHONE_RE);
          if (mPh) {
            const np = normPhone(mPh[0]);
            if (np && blacklist[np] && !msg.out) {
              await client.sendMessage(cid, { message: `⚠️ ЕСКЕРТУ: ${np} ҚАРА ТІЗІМДЕ! Себебі: ${blacklist[np]}`, replyTo: msg.id });
            }
          }
        } else if (!msg.out && txt.length >= 6 && txt.length <= 220) {
          if (SPAM_RE.test(txt) || DRIVER_SKIP.test(txt)) return;
          const mPh = txt.match(PHONE_RE);
          if (!mPh) return;
          const np = normPhone(mPh[0]);
          const key = np + "_" + txt.slice(0, 20);
          if (recentOrders.has(key)) return;
          recentOrders.add(key);
          if (recentOrders.size > 300) recentOrders.clear();

          const target = pickTargetGroup(txt, groups);
          if (target) {
            const warn = blacklist[np] ? `\n⚠️ ҚАРА ТІЗІМДЕ: ${blacklist[np]}` : "";
            await client.sendMessage(Number("-100" + target.id), { message: `🚖 ${txt}${warn}` });
          }
        }
      } catch (_) {}
    }, new NewMessage({}));
  } catch (e) { console.error("Guard err:", e.message); }
})();
