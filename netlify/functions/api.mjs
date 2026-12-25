import { getStore } from "@netlify/blobs";

const SECRET = "02a54229bfe9b6232a173569e97b541aeda125ce37e0d085";
const ADMIN = "b98fc0735e03fc85";

async function hmacHex(payload) {
  const enc = new TextEncoder();
  const k = await crypto.subtle.importKey('raw', enc.encode(SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', k, enc.encode(payload));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export const config = { path: "/api" };

export default async (req) => {
  const url = new URL(req.url);
  const q = url.searchParams;
  const store = getStore({ name: "xykeys", consistency: "strong" });

  if (q.get("admin") === ADMIN) {
    if (q.get("list")) {
      const out = [];
      const { blobs } = await store.list();
      for (const b of blobs) out.push([b.key, await store.get(b.key, { type: "json" })]);
      return new Response(JSON.stringify(out, null, 1));
    }
    const del = q.get("del");
    if (del) { await store.delete(del); return new Response("DELETED " + del); }
    const reset = q.get("reset");
    if (reset) {
      const info = await store.get(reset, { type: "json" });
      if (!info) return new Response("NO invalid");
      info.dev = "";
      await store.setJSON(reset, info);
      return new Response("DEVICE RESET " + reset);
    }
    const set = q.get("set");
    if (set) {
      const old = (await store.get(set, { type: "json" })) || {};
      const info = { exp: q.get("exp") || old.exp || "", dev: q.get("dev") ?? old.dev ?? "", status: q.get("status") || old.status || "ok" };
      await store.setJSON(set, info);
      return new Response("SAVED " + set + " " + JSON.stringify(info));
    }
    return new Response("ADMIN: ?admin=..&list=1 | &set=KEY&exp=YYYY-MM-DD | &del=KEY | &reset=KEY");
  }

  const key = (q.get("key") || "").trim();
  const dev = (q.get("dev") || "").trim();
  if (!key) return new Response("NO invalid");
  const info = await store.get(key, { type: "json" });
  if (!info) return new Response("NO invalid");
  if (info.status && info.status !== "ok") return new Response("NO disabled");
  if (info.exp && new Date(info.exp + "T23:59:59Z") < new Date()) return new Response("NO expired");
  if (info.dev && info.dev !== dev) return new Response("NO bound");
  if (!info.dev) { info.dev = dev; await store.setJSON(key, info); }
  const payload = JSON.stringify({ k: key, d: dev, e: info.exp || "" });
  const b64 = btoa(unescape(encodeURIComponent(payload)));
  return new Response("OK " + b64 + "." + await hmacHex(payload));
};
