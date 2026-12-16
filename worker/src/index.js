// The presence server of the "Amigos" plugin on Cloudflare Workers: the same protocol as
// ../server.js (see the top of that file), so the plugin works with either.
//
// One Durable Object ("global") holds every connection and the data, in its SQLite storage:
// friend lists, names, declined requests, last-seen times and avatars. Connections use the
// WebSocket Hibernation API, so the object sleeps (and costs nothing) while nobody sends anything;
// what each connection needs to survive that (its auth, challenge and status) is kept in its
// attachment.

import { DurableObject } from "cloudflare:workers";

const MAX_FRIENDS = 300;
const MAX_TEXT = 32 * 1024;
const MAX_DM = 300;
const MAX_INBOX = 50; // private messages kept for a player who is offline
const MAX_AVATAR = 10 * 1024 * 1024; // the same as the client allows for the avatar
const CHUNK = 512 * 1024; // avatars are stored in rows of this size (a row holds at most 2 MB)
const AUTH = /^[A-Za-z0-9_-]{43}$/;
const CORS = { "Access-Control-Allow-Origin": "*" };
const PING = '{"t":"ping"}';
const PONG = '{"t":"pong"}';
const REAP_EVERY = 60000; // how often connections that went silent are closed
const SILENT_FOR = 100000; // the plugin pings every 30 s: this long without anything means it is gone
const HELLO_WITHIN = 15000;
const DIRECTORY_MAX = 200; // players per answer of the public list
const DIRECTORY_EVERY = 2000; // ms between two requests of the list from one connection

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: { ...CORS, "Access-Control-Allow-Methods": "GET, PUT", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "86400" },
      });
    }
    if (url.pathname === "/" && request.headers.get("Upgrade") !== "websocket") {
      return new Response("Amigos presence server: ok\n", { headers: { ...CORS, "Content-Type": "text/plain" } });
    }
    const hub = env.HUB.get(env.HUB.idFromName("global"));
    return hub.fetch(request);
  },
};

// ── Helpers ──────────────────────────────────────────────────────────────────
const str = (v, max) => (typeof v === "string" ? v.slice(0, max) : null);
const cleanName = (name) => str(name, 25)?.trim() || "?";

function cleanStatus(status) {
  if (!status || typeof status !== "object") return { screen: null, room: null };
  const r = status.room;
  const num = (v) => (Number.isFinite(v) ? Math.max(0, Math.min(99, v | 0)) : null);
  const room = r && typeof r === "object"
    ? {
        name: str(r.name, 60),
        id: typeof r.id === "string" && /^[A-Za-z0-9_-]{1,40}$/.test(r.id) ? r.id : null,
        password: !!r.password,
        players: num(r.players),
        maxPlayers: num(r.maxPlayers),
        host: !!r.host,
        me: Number.isInteger(r.me) && r.me >= 0 && r.me < 1e6 ? r.me : null, // the player's id in the room
      }
    : null;
  // visible: other players of the plugin in the same room can find this one, to add it.
  return { screen: str(status.screen, 20), room, visible: !!(room && status.visible) };
}

function cleanFriends(list, self) {
  if (!Array.isArray(list)) return new Set();
  const set = new Set(list.filter((a) => typeof a === "string" && AUTH.test(a)).slice(0, MAX_FRIENDS));
  set.delete(self);
  return set;
}

function imageType(b) {
  const ascii = (from, to) => String.fromCharCode(...b.subarray(from, to));
  if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return "image/png";
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  if (b.length >= 6 && ascii(0, 4) === "GIF8") return "image/gif";
  if (b.length >= 12 && ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP") return "image/webp";
  return null;
}

const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const randomId = (n) => b64url(crypto.getRandomValues(new Uint8Array(n)));

async function verify({ x, y, signature }, nonce) {
  if (![x, y].every((v) => typeof v === "string" && AUTH.test(v))) return false;
  if (typeof signature !== "string" || !/^[A-Za-z0-9_-]{40,200}$/.test(signature)) return false;
  try {
    const key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x, y, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, fromB64url(signature), new TextEncoder().encode("hbfriends:" + nonce));
  } catch {
    return false;
  }
}

// ── The hub ──────────────────────────────────────────────────────────────────
export class FriendsHub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS users (
      auth TEXT PRIMARY KEY, name TEXT, friends TEXT, declined TEXT, avatar_hash TEXT, avatar_type TEXT, last_seen INTEGER)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS avatar_chunks (auth TEXT, n INTEGER, data BLOB, PRIMARY KEY (auth, n))`);
    // Added later: friends who removed this player while its list still had them.
    if (!this.sql.exec("PRAGMA table_info(users)").toArray().some((c) => c.name === "removed_by")) {
      this.sql.exec("ALTER TABLE users ADD COLUMN removed_by TEXT");
    }
    // Added later: the player left the public list (no longer used: the list became opt-in).
    if (!this.sql.exec("PRAGMA table_info(users)").toArray().some((c) => c.name === "hidden")) {
      this.sql.exec("ALTER TABLE users ADD COLUMN hidden INTEGER");
    }
    // Added later: the player joined the public list (nobody is in it until their plugin asks).
    if (!this.sql.exec("PRAGMA table_info(users)").toArray().some((c) => c.name === "listed")) {
      this.sql.exec("ALTER TABLE users ADD COLUMN listed INTEGER");
    }
    // Private messages that wait for a player who is offline.
    this.sql.exec(`CREATE TABLE IF NOT EXISTS dms (id INTEGER PRIMARY KEY AUTOINCREMENT, to_auth TEXT, from_auth TEXT, name TEXT, text TEXT, at INTEGER)`);
    this.sql.exec("CREATE INDEX IF NOT EXISTS dms_to ON dms (to_auth)");
    // Pings are answered without waking the object up.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair(PING, PONG));
    // auth → { name, friends: Set, declined: Set, avatar: { hash, type } | null, lastSeen }
    this.users = new Map();
    for (const u of this.sql.exec("SELECT * FROM users").toArray()) {
      this.users.set(u.auth, {
        name: u.name ?? "?",
        friends: new Set(JSON.parse(u.friends || "[]")),
        declined: new Set(JSON.parse(u.declined || "[]")),
        removedBy: new Set(JSON.parse(u.removed_by || "[]")),
        avatar: u.avatar_hash ? { hash: u.avatar_hash, type: u.avatar_type } : null,
        lastSeen: u.last_seen ?? null,
        listed: u.listed === 1,
      });
    }
    // auth → socket of the players connected now (rebuilt after the object wakes up).
    this.online = new Map();
    for (const ws of ctx.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a?.auth && !a.replaced) this.online.set(a.auth, ws);
    }
    this.tickets = new Map(); // ticket → { auth, expires } (lost if the object sleeps: they last a minute)
  }

  // ── Storage ──
  user(auth) {
    if (!this.users.has(auth)) this.users.set(auth, { name: "?", friends: new Set(), declined: new Set(), removedBy: new Set(), avatar: null, lastSeen: null, listed: false });
    return this.users.get(auth);
  }

  save(auth) {
    const u = this.users.get(auth);
    if (!u) return;
    this.sql.exec(
      `INSERT INTO users (auth, name, friends, declined, removed_by, avatar_hash, avatar_type, last_seen, listed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(auth) DO UPDATE SET name = excluded.name, friends = excluded.friends, declined = excluded.declined,
         removed_by = excluded.removed_by, avatar_hash = excluded.avatar_hash, avatar_type = excluded.avatar_type, last_seen = excluded.last_seen,
         listed = excluded.listed`,
      auth, u.name, JSON.stringify([...u.friends]), JSON.stringify([...u.declined]), JSON.stringify([...u.removedBy]),
      u.avatar?.hash ?? null, u.avatar?.type ?? null, u.lastSeen ?? null, u.listed ? 1 : 0
    );
  }

  // ── Relations (as in server.js) ──
  isMutual(a, b) {
    return !!(this.users.get(a)?.friends.has(b) && this.users.get(b)?.friends.has(a));
  }

  statusOf(auth) {
    return this.online.get(auth)?.deserializeAttachment()?.status ?? null;
  }

  presenceOf(auth, forceOffline = false) {
    const on = !forceOffline && this.online.has(auth);
    const u = this.users.get(auth);
    return { t: "presence", auth, online: on, name: u?.name ?? "?", avatar: forceOffline ? null : u?.avatar?.hash ?? null, status: on ? this.statusOf(auth) : null };
  }

  relationsOf(auth) {
    const me = this.users.get(auth);
    const friends = [];
    const outgoing = [];
    for (const other of me?.friends ?? []) {
      const ou = this.users.get(other);
      if (this.isMutual(auth, other)) {
        friends.push({ auth: other, name: ou?.name ?? "?", avatar: ou?.avatar?.hash ?? null, online: this.online.has(other), lastSeen: ou?.lastSeen ?? null });
      } else {
        outgoing.push(other);
      }
    }
    const incoming = [];
    for (const [other, u] of this.users) {
      if (other !== auth && u.friends.has(auth) && !me?.friends.has(other) && !me?.declined.has(other)) {
        incoming.push({ auth: other, name: u.name, avatar: u.avatar?.hash ?? null });
      }
    }
    return { t: "relations", friends, incoming, outgoing };
  }

  // The public list (as in server.js): online first, then by last seen.
  directoryOf(auth, query) {
    const q = str(query, 25)?.trim().toLowerCase() || "";
    const found = [];
    for (const [other, u] of this.users) {
      if (other === auth || !u.listed || !u.lastSeen) continue;
      if (q && !u.name.toLowerCase().includes(q)) continue;
      found.push([other, u]);
    }
    found.sort(([a, ua], [b, ub]) => this.online.has(b) - this.online.has(a) || (ub.lastSeen ?? 0) - (ua.lastSeen ?? 0));
    const players = found.slice(0, DIRECTORY_MAX).map(([other, u]) => {
      const att = this.online.get(other)?.deserializeAttachment();
      return {
        auth: other, name: u.name, avatar: u.avatar?.hash ?? null, online: !!att, lastSeen: u.lastSeen,
        room: att?.publicRoom ? att.status?.room ?? null : null,
      };
    });
    return { t: "directory", q, total: found.length, players };
  }

  // The player connected now whose shared room is `roomId` with player id `id`, or null. Only for
  // someone who shares that same room (`askerAuth`), and only players with status.visible (as in server.js).
  whoIs(askerAuth, roomId, id) {
    if (typeof roomId !== "string" || !roomId || !Number.isInteger(id)) return null;
    if (this.online.get(askerAuth)?.deserializeAttachment()?.status?.room?.id !== roomId) return null;
    for (const [auth, ws] of this.online) {
      const status = ws.deserializeAttachment()?.status;
      if (auth !== askerAuth && status?.visible && status.room?.id === roomId && status.room.me === id) return auth;
    }
    return null;
  }

  send(ws, msg) {
    try {
      ws?.send(JSON.stringify(msg));
    } catch {
      // closing
    }
  }

  pushRelations(auth) {
    const ws = this.online.get(auth);
    if (ws) this.send(ws, this.relationsOf(auth));
  }

  broadcast(auth, { relations = false } = {}) {
    for (const other of this.users.get(auth)?.friends ?? []) {
      const ws = this.online.get(other);
      if (!ws || other === auth || !this.isMutual(auth, other)) continue;
      this.send(ws, this.presenceOf(auth));
      if (relations) this.send(ws, this.relationsOf(other));
    }
  }

  // The ones who added `auth` without being its friends see its name and avatar in their requests.
  pushToRequesters(auth) {
    for (const [other, ou] of this.users) if (ou.friends.has(auth) && !this.isMutual(auth, other)) this.pushRelations(other);
  }

  // Removing a friend takes `auth` out of their list too, so neither one is left with a request.
  friendsChanged(auth, before) {
    const after = this.users.get(auth).friends;
    const mine = this.online.get(auth);
    for (const other of new Set([...before, ...after])) {
      if (other === auth) continue;
      const wasMutual = before.has(other) && !!this.users.get(other)?.friends.has(auth);
      if (wasMutual && !after.has(other)) {
        const ou = this.users.get(other);
        ou.friends.delete(auth);
        ou.removedBy.add(auth);
        this.save(other);
        this.send(this.online.get(other), { t: "unfriended", auth });
      }
      this.pushRelations(other);
      const nowMutual = this.isMutual(auth, other);
      if (wasMutual === nowMutual) continue;
      const theirs = this.online.get(other);
      if (mine && (theirs || !nowMutual)) this.send(mine, this.presenceOf(other, !nowMutual));
      if (theirs && (mine || !nowMutual)) this.send(theirs, this.presenceOf(auth, !nowMutual));
    }
    this.pushRelations(auth);
  }

  // ── Avatars ──
  setAvatar(auth, bytes) {
    const u = this.user(auth);
    if (!bytes) {
      if (!u.avatar) return true;
      u.avatar = null;
      this.sql.exec("DELETE FROM avatar_chunks WHERE auth = ?", auth);
    } else {
      const type = imageType(bytes);
      if (!type) return false;
      return crypto.subtle.digest("SHA-256", bytes).then((d) => {
        const hash = b64url(new Uint8Array(d)).slice(0, 16);
        if (u.avatar?.hash === hash) return true;
        this.ctx.storage.transactionSync(() => {
          this.sql.exec("DELETE FROM avatar_chunks WHERE auth = ?", auth);
          for (let i = 0, n = 0; i < bytes.length; i += CHUNK, n++) {
            this.sql.exec("INSERT INTO avatar_chunks (auth, n, data) VALUES (?, ?, ?)", auth, n, bytes.subarray(i, i + CHUNK));
          }
          u.avatar = { hash, type };
          this.save(auth);
        });
        this.broadcast(auth, { relations: true });
        this.pushToRequesters(auth);
        return true;
      });
    }
    this.save(auth);
    this.broadcast(auth, { relations: true });
    this.pushToRequesters(auth);
    return true;
  }

  readAvatar(auth) {
    const rows = this.sql.exec("SELECT data FROM avatar_chunks WHERE auth = ? ORDER BY n", auth).toArray();
    if (!rows.length) return null;
    const parts = rows.map((r) => new Uint8Array(r.data));
    const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let at = 0;
    for (const p of parts) {
      out.set(p, at);
      at += p.length;
    }
    return out;
  }

  newTicket(auth) {
    const now = Date.now();
    for (const [t, v] of this.tickets) if (v.expires < now) this.tickets.delete(t);
    const ticket = randomId(18);
    this.tickets.set(ticket, { auth, expires: now + 60000 });
    return ticket;
  }

  // ── HTTP ──
  async fetch(request) {
    const url = new URL(request.url);
    if (request.headers.get("Upgrade") === "websocket") {
      const pair = new WebSocketPair();
      const nonce = randomId(24);
      this.ctx.acceptWebSocket(pair[1]);
      pair[1].serializeAttachment({ nonce, auth: null, status: null, tokens: 20, avatarTokens: 3, at: Date.now(), opened: Date.now() });
      pair[1].send(JSON.stringify({ t: "challenge", nonce }));
      if ((await this.ctx.storage.getAlarm()) == null) await this.ctx.storage.setAlarm(Date.now() + REAP_EVERY);
      return new Response(null, { status: 101, webSocket: pair[0] });
    }
    const match = /^\/avatar\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    if (match && request.method === "GET") {
      const avatar = this.users.get(match[1])?.avatar;
      const bytes = avatar && this.readAvatar(match[1]);
      if (!bytes) return new Response(null, { status: 404, headers: CORS });
      return new Response(bytes, {
        headers: {
          ...CORS,
          "Content-Type": avatar.type,
          "Cache-Control": url.searchParams.get("v") === avatar.hash ? "public, max-age=31536000, immutable" : "no-cache",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    if (match && request.method === "PUT") {
      const key = url.searchParams.get("ticket") ?? "";
      const ticket = this.tickets.get(key);
      if (!ticket || ticket.auth !== match[1] || ticket.expires < Date.now()) return new Response(null, { status: 403, headers: CORS });
      this.tickets.delete(key);
      // The body is read even when it is too big: answering before reading it breaks the connection
      // instead of giving the 413 (Cloudflare refuses bodies over 100 MB before this runs).
      const bytes = new Uint8Array(await request.arrayBuffer());
      if (bytes.length > MAX_AVATAR) return new Response(null, { status: 413, headers: CORS });
      if (!(await this.setAvatar(match[1], bytes))) return new Response(null, { status: 415, headers: CORS });
      return Response.json({ avatar: this.users.get(match[1])?.avatar?.hash ?? null }, { headers: CORS });
    }
    return new Response(null, { status: 404, headers: CORS });
  }

  // ── WebSocket ──
  async webSocketMessage(ws, raw) {
    if (typeof raw !== "string" || raw.length > MAX_TEXT) return;
    const a = ws.deserializeAttachment() ?? {};
    // Messages arriving faster than 5 a second (after a burst of 20) are dropped.
    const now = Date.now();
    a.tokens = Math.min(20, (a.tokens ?? 20) + ((now - (a.at ?? now)) / 1000) * 5);
    a.avatarTokens = Math.min(3, (a.avatarTokens ?? 3) + ((now - (a.at ?? now)) / 1000) * 0.1);
    a.at = now;
    if (a.tokens < 1) return ws.serializeAttachment(a);
    a.tokens--;
    ws.serializeAttachment(a);

    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (!a.auth) {
      if (msg.t !== "hello" || a.verifying) return;
      ws.serializeAttachment({ ...a, verifying: true });
      if (!(await verify(msg, a.nonce))) {
        this.send(ws, { t: "error", message: "Invalid auth signature" });
        ws.close(4003, "bad auth");
        return;
      }
      const auth = msg.x;
      const previous = this.online.get(auth);
      if (previous && previous !== ws) {
        previous.serializeAttachment({ ...previous.deserializeAttachment(), replaced: true });
        try {
          previous.close(4000, "connected elsewhere");
        } catch {
          // already closed
        }
      }
      const u = this.user(auth);
      const before = u.friends;
      u.name = cleanName(msg.name);
      // The friends who removed this player while it was away are dropped from its list.
      const listed = cleanFriends(msg.friends, auth);
      const gone = [...listed].filter((x) => u.removedBy.has(x));
      for (const x of gone) listed.delete(x);
      u.removedBy = new Set(gone);
      u.friends = listed;
      u.lastSeen = Date.now();
      if (typeof msg.listed === "boolean") u.listed = msg.listed;
      ws.serializeAttachment({ ...ws.deserializeAttachment(), auth, verifying: false, status: cleanStatus(msg.status), publicRoom: msg.publicRoom === true });
      this.online.set(auth, ws);
      this.save(auth);
      this.send(ws, { t: "welcome", auth, avatar: u.avatar?.hash ?? null });
      for (const x of gone) this.send(ws, { t: "unfriended", auth: x });
      // The messages that waited for this player (only from those who are still friends).
      const waiting = this.sql.exec("SELECT from_auth, name, text, at FROM dms WHERE to_auth = ? ORDER BY id", auth).toArray();
      if (waiting.length) this.sql.exec("DELETE FROM dms WHERE to_auth = ?", auth);
      for (const m of waiting) {
        if (this.isMutual(auth, m.from_auth)) this.send(ws, { t: "dm", from: m.from_auth, name: m.name, text: m.text, at: m.at });
      }
      for (const other of u.friends) if (this.online.has(other) && this.isMutual(auth, other)) this.send(ws, this.presenceOf(other));
      this.broadcast(auth, { relations: true });
      this.friendsChanged(auth, before);
      return;
    }

    const auth = a.auth;
    const u = this.user(auth);
    switch (msg.t) {
      case "friends": {
        const before = u.friends;
        u.friends = cleanFriends(msg.friends, auth);
        for (const other of u.friends) {
          if (!before.has(other)) {
            u.declined.delete(other);
            u.removedBy.delete(other);
            const ou = this.users.get(other);
            if (ou?.declined.delete(auth)) this.save(other);
          }
        }
        this.save(auth);
        this.friendsChanged(auth, before);
        break;
      }
      case "decline":
        if (typeof msg.from !== "string" || !AUTH.test(msg.from)) break;
        u.declined.add(msg.from);
        this.save(auth);
        this.pushRelations(auth);
        break;
      case "status":
        ws.serializeAttachment({ ...ws.deserializeAttachment(), status: cleanStatus(msg.status) });
        this.broadcast(auth);
        break;
      case "name": {
        const name = cleanName(msg.name);
        if (name === u.name) break;
        u.name = name;
        this.save(auth);
        this.broadcast(auth, { relations: true });
        this.pushToRequesters(auth);
        break;
      }
      case "avatarClear":
        this.setAvatar(auth, null);
        break;
      case "avatarUpload": {
        const att = ws.deserializeAttachment();
        if (!(att.avatarTokens >= 1)) break;
        att.avatarTokens--;
        ws.serializeAttachment(att);
        this.send(ws, { t: "avatarTicket", ticket: this.newTicket(auth) });
        break;
      }
      case "invite": {
        const to = this.online.get(msg.to);
        const room = this.statusOf(auth)?.room;
        if (!to || !room?.id || typeof msg.to !== "string" || !this.isMutual(auth, msg.to)) break;
        this.send(to, { t: "invite", from: auth, name: u.name, room });
        break;
      }
      case "listing": {
        if (typeof msg.listed === "boolean" && u.listed !== msg.listed) {
          u.listed = msg.listed;
          this.save(auth);
        }
        if (typeof msg.room === "boolean") ws.serializeAttachment({ ...ws.deserializeAttachment(), publicRoom: msg.room });
        break;
      }
      case "directory": {
        const att = ws.deserializeAttachment();
        if (now - (att.directoryAt ?? 0) < DIRECTORY_EVERY) break;
        ws.serializeAttachment({ ...att, directoryAt: now });
        this.send(ws, this.directoryOf(auth, msg.q));
        break;
      }
      case "whois": {
        const found = this.whoIs(auth, msg.room, msg.id);
        this.send(ws, {
          t: "whois", room: str(msg.room, 40), id: Number.isInteger(msg.id) ? msg.id : null,
          auth: found, name: found ? this.users.get(found)?.name ?? "?" : null,
        });
        break;
      }
      case "dm": {
        const id = typeof msg.id === "string" ? msg.id.slice(0, 40) : null;
        const to = typeof msg.to === "string" ? msg.to : "";
        const text = str(msg.text, MAX_DM)?.trim();
        if (!text) break;
        if (!this.isMutual(auth, to)) {
          this.send(ws, { t: "dmFailed", id, to });
          break;
        }
        const at = Date.now();
        const target = this.online.get(to);
        if (target) {
          this.send(target, { t: "dm", from: auth, name: u.name, text, at });
        } else {
          this.sql.exec("INSERT INTO dms (to_auth, from_auth, name, text, at) VALUES (?, ?, ?, ?, ?)", to, auth, u.name, text, at);
          this.sql.exec("DELETE FROM dms WHERE to_auth = ? AND id NOT IN (SELECT id FROM dms WHERE to_auth = ? ORDER BY id DESC LIMIT ?)", to, to, MAX_INBOX);
        }
        this.send(ws, { t: "dmSent", id, to, at, queued: !target });
        break;
      }
      case "roomMates": {
        const mine = this.statusOf(auth);
        const id = mine?.room?.id;
        const players = [];
        if (id && mine.visible) {
          for (const [other, sock] of this.online) {
            const st = sock.deserializeAttachment()?.status;
            if (other !== auth && st?.visible && st.room?.id === id) {
              const ou = this.users.get(other);
              players.push({ auth: other, name: ou?.name ?? "?", avatar: ou?.avatar?.hash ?? null });
              if (players.length >= 40) break;
            }
          }
        }
        this.send(ws, { t: "roomMates", players });
        break;
      }
      case "ping":
        this.send(ws, { t: "pong" });
        break;
    }
  }

  // Closes connections that went silent (a computer that slept or lost its network) and the ones
  // that never said hello; comes back while there are connections.
  async alarm() {
    const now = Date.now();
    const sockets = this.ctx.getWebSockets();
    for (const ws of sockets) {
      const a = ws.deserializeAttachment() ?? {};
      const heard = Math.max(a.at ?? 0, this.ctx.getWebSocketAutoResponseTimestamp(ws)?.getTime() ?? 0);
      if ((!a.auth && now - (a.opened ?? 0) > HELLO_WITHIN) || (a.auth && now - heard > SILENT_FOR)) {
        this.closed(ws);
        try {
          ws.close(4001, "silent");
        } catch {
          // already closed
        }
      }
    }
    if (this.ctx.getWebSockets().length) await this.ctx.storage.setAlarm(now + REAP_EVERY);
  }

  async webSocketClose(ws, code) {
    this.closed(ws);
    try {
      ws.close(code === 1005 ? 1000 : code, "bye");
    } catch {
      // already closed
    }
  }

  async webSocketError(ws) {
    this.closed(ws);
  }

  closed(ws) {
    const a = ws.deserializeAttachment();
    if (!a?.auth || a.replaced || this.online.get(a.auth) !== ws) return;
    this.online.delete(a.auth);
    const u = this.user(a.auth);
    u.lastSeen = Date.now();
    this.save(a.auth);
    this.broadcast(a.auth, { relations: true });
  }
}
