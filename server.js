// Presence server for the "Amigos" plugin (public/addons/plugins/friends.js).
//
// Players of node-haxball-client connect over WebSocket and prove who they are by signing a random
// challenge with their Haxball auth key (app.signWithAuth). Their id is their public auth, the same
// one room hosts see. Each player sends the list of auths they added. Two players are friends when
// both added each other; adding someone who has not added you is a request, which they accept (by
// adding you back) or decline. Friends see each other's presence (online, and which room they are
// in), name and avatar. Friend lists, names and avatars are kept in data.json and avatars/.
//
//   npm install && npm start            # PORT=8787 by default
//
// Protocol (JSON text messages):
//   server → { t: "challenge", nonce }
//   client → { t: "hello", x, y, signature, name, friends: [auth], status }   (signature of "hbfriends:" + nonce)
//   server → { t: "welcome", auth, avatar } | { t: "error", message }
//   client → { t: "friends", friends: [auth] } | { t: "status", status } | { t: "name", name }
//            { t: "decline", from } | { t: "avatarClear" } | { t: "avatarUpload" }
//   server → { t: "avatarTicket", ticket }: PUT the avatar (PNG, JPEG, GIF or WebP, up to 10 MB) to
//            /avatar/<auth>?ticket=<ticket> within a minute; the ticket works once.
//   server → { t: "relations", friends: [{ auth, name, avatar, online, lastSeen }], incoming: [{ auth, name, avatar }], outgoing: [auth] }
//            (sent on every change: friends are mutual; outgoing are requests not accepted yet)
//   server → { t: "presence", auth, online, name, avatar, status } (for every friend, on every change)
//   client → { t: "invite", to }: invites a friend who is online to the room you are in (shared, with an id)
//   server → { t: "invite", from, name, room }: to that friend
//   client → { t: "dm", to, text, id }: a private message to a friend (up to 300 characters). If they are
//            offline it waits for them (up to 50 per player).
//   server → { t: "dm", from, name, text, at }: to the friend (now, or when they connect)
//   server → { t: "dmSent", id, to, at, queued } | { t: "dmFailed", id, to }: to the sender
//   client → { t: "roomMates" }: who else in your room uses the plugin (both must share the room and
//            have status.visible on)
//   server → { t: "roomMates", players: [{ auth, name, avatar }] }
//   server → { t: "unfriended", auth }: that friend removed you, so drop them from your list too
//            (removing a friend ends the friendship on both sides; it does not leave a request).
//
// Public list (only the players who joined it):
//   client → { t: "listing", listed, room }: `listed: true` joins the list, `false` leaves it (kept
//            between connections; nobody is in it until their plugin asks, so older plugins never
//            are). `room: true` shows in it the room you are in (only what you share with friends;
//            off by default). hello can carry `listed` and `publicRoom` too.
//   client → { t: "directory", q }: asks for the list, optionally only names containing `q`
//            (at most one request every 2 s).
//   server → { t: "directory", q, total, players: [{ auth, name, avatar, online, lastSeen, room }] }:
//            online players first, then by last seen; at most 200 (total says how many matched).
//
// Who is a player of your room (to send them a request from the room's player list):
//   status.room.me: your player id in the room.
//   client → { t: "whois", room, id }  →  server → { t: "whois", room, id, auth, name }: the player
//            connected now whose shared room is `room` with player id `id`. Only when the one asking
//            shares that same room and that player has status.visible on (auth null otherwise), so
//            nobody outside the room learns who is in it.
//
// HTTP: GET /avatar/<auth> serves a player's avatar (add ?v=<avatar> to cache it), PUT uploads it
// (with a ticket), GET / says ok. The same protocol runs on Cloudflare (worker/).

import { createServer } from "node:http";
import { WebSocketServer } from "ws";
import { createHash, randomBytes, webcrypto } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const PORT = Number(process.env.PORT) || 8787;
const DATA_DIR = process.env.DATA_DIR || fileURLToPath(new URL(".", import.meta.url));
const DATA_FILE = join(DATA_DIR, "data.json");
const AVATAR_DIR = join(DATA_DIR, "avatars");
const MAX_FRIENDS = 300;
const MAX_TEXT = 32 * 1024;
const MAX_AVATAR = 10 * 1024 * 1024; // the same as the client allows for the avatar
const DIRECTORY_MAX = 200; // players per answer of the public list
const DIRECTORY_EVERY = 2000; // ms between two requests of the list from one connection
const MAX_DM = 300;
const MAX_INBOX = 50; // private messages kept for a player who is offline
const AUTH = /^[A-Za-z0-9_-]{43}$/;
const { subtle } = webcrypto;

mkdirSync(AVATAR_DIR, { recursive: true });

// ── Stored data ──────────────────────────────────────────────────────────────
// auth → { name, friends: Set<auth>, declined: Set<auth>, avatar: { hash, type } | null, lastSeen, listed }
// declined: who this player declined; their request stays hidden until they add this player again.
// removedBy: friends who removed this player while its list still had them; its next hello drops them.
// listed: the player joined the public list (older data had `hidden` instead: it is ignored, so
// everyone starts out of the list).
// inbox: private messages that arrived while this player was offline: [{ from, name, text, at }].
const users = loadUsers();

function loadUsers() {
  try {
    const data = JSON.parse(readFileSync(DATA_FILE, "utf8"));
    return new Map(Object.entries(data.users ?? {}).filter(([auth]) => AUTH.test(auth)).map(([auth, u]) => [auth, {
      name: typeof u.name === "string" ? u.name : "?",
      friends: new Set((u.friends ?? []).filter((a) => AUTH.test(a))),
      declined: new Set((u.declined ?? []).filter((a) => AUTH.test(a))),
      removedBy: new Set((u.removedBy ?? []).filter((a) => AUTH.test(a))),
      inbox: Array.isArray(u.inbox) ? u.inbox.filter((m) => AUTH.test(m?.from) && typeof m.text === "string").slice(-MAX_INBOX) : [],
      avatar: u.avatar?.hash && u.avatar?.type ? { hash: String(u.avatar.hash), type: String(u.avatar.type) } : null,
      lastSeen: Number(u.lastSeen) || null,
      listed: u.listed === true,
    }]));
  } catch {
    return new Map();
  }
}

let saveTimer = null;
function save() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    const data = { users: Object.fromEntries([...users].map(([auth, u]) => [auth, {
      name: u.name, friends: [...u.friends], declined: [...u.declined], removedBy: [...u.removedBy], inbox: u.inbox, avatar: u.avatar, lastSeen: u.lastSeen, listed: u.listed,
    }])) };
    try {
      writeFileSync(DATA_FILE + ".tmp", JSON.stringify(data));
      renameSync(DATA_FILE + ".tmp", DATA_FILE);
    } catch (e) {
      console.error("Could not save data", e);
    }
  }, 500);
}

const user = (auth) => {
  if (!users.has(auth)) users.set(auth, { name: "?", friends: new Set(), declined: new Set(), removedBy: new Set(), inbox: [], avatar: null, lastSeen: null, listed: false });
  return users.get(auth);
};

// ── Relations ────────────────────────────────────────────────────────────────
// auth → { ws, auth, status } of the players connected now.
const online = new Map();

const isMutual = (a, b) => !!(users.get(a)?.friends.has(b) && users.get(b)?.friends.has(a));
const avatarOf = (auth) => users.get(auth)?.avatar?.hash ?? null;
const nameOf = (auth) => users.get(auth)?.name ?? "?";

function relationsOf(auth) {
  const me = users.get(auth);
  const friends = [];
  const outgoing = [];
  for (const other of me?.friends ?? []) {
    if (isMutual(auth, other)) {
      friends.push({ auth: other, name: nameOf(other), avatar: avatarOf(other), online: online.has(other), lastSeen: users.get(other)?.lastSeen ?? null });
    } else {
      outgoing.push(other);
    }
  }
  const incoming = [];
  for (const [other, u] of users) {
    if (other !== auth && u.friends.has(auth) && !me?.friends.has(other) && !me?.declined.has(other)) {
      incoming.push({ auth: other, name: u.name, avatar: u.avatar?.hash ?? null });
    }
  }
  return { t: "relations", friends, incoming, outgoing };
}

const send = (ws, msg) => ws.readyState === ws.OPEN && ws.send(JSON.stringify(msg));

function pushRelations(auth) {
  const client = online.get(auth);
  if (client) send(client.ws, relationsOf(auth));
}

function presenceOf(auth) {
  const client = online.get(auth);
  return { t: "presence", auth, online: !!client, name: nameOf(auth), avatar: avatarOf(auth), status: client?.status ?? null };
}

// Tells every friend of `auth` that connected now about its presence (and their lists, which show
// the name, avatar and "last seen").
function broadcast(auth, { relations = false } = {}) {
  for (const other of users.get(auth)?.friends ?? []) {
    const client = online.get(other);
    if (!client || other === auth || !isMutual(auth, other)) continue;
    send(client.ws, presenceOf(auth));
    if (relations) send(client.ws, relationsOf(other));
  }
}

// After `auth` changed its friend list from `before`: everyone involved gets new lists, and the
// pairs that became friends see each other's presence (the ones that stopped get "offline").
// Removing a friend takes `auth` out of their list too, so neither one is left with a request.
function friendsChanged(auth, before) {
  const after = users.get(auth).friends;
  const client = online.get(auth);
  for (const other of new Set([...before, ...after])) {
    if (other === auth) continue;
    const wasMutual = before.has(other) && !!users.get(other)?.friends.has(auth);
    if (wasMutual && !after.has(other)) {
      const ou = users.get(other);
      ou.friends.delete(auth);
      ou.removedBy.add(auth);
      save();
      const otherClient = online.get(other);
      if (otherClient) send(otherClient.ws, { t: "unfriended", auth });
    }
    pushRelations(other);
    const nowMutual = isMutual(auth, other);
    if (wasMutual === nowMutual) continue;
    const otherClient = online.get(other);
    if (client && (otherClient || !nowMutual)) send(client.ws, nowMutual ? presenceOf(other) : { t: "presence", auth: other, online: false, name: nameOf(other), avatar: null, status: null });
    if (otherClient && (client || !nowMutual)) send(otherClient.ws, nowMutual ? presenceOf(auth) : { t: "presence", auth, online: false, name: nameOf(auth), avatar: null, status: null });
  }
  pushRelations(auth);
}

// The public list: the players who did not leave it, online first and then by last seen.
function directoryOf(auth, query) {
  const q = str(query, 25)?.trim().toLowerCase() || "";
  const found = [];
  for (const [other, u] of users) {
    if (other === auth || !u.listed || !u.lastSeen) continue;
    if (q && !u.name.toLowerCase().includes(q)) continue;
    found.push([other, u]);
  }
  found.sort(([a, ua], [b, ub]) => online.has(b) - online.has(a) || (ub.lastSeen ?? 0) - (ua.lastSeen ?? 0));
  const players = found.slice(0, DIRECTORY_MAX).map(([other, u]) => {
    const client = online.get(other);
    return {
      auth: other, name: u.name, avatar: u.avatar?.hash ?? null, online: !!client, lastSeen: u.lastSeen,
      room: client?.publicRoom ? client.status?.room ?? null : null,
    };
  });
  return { t: "directory", q, total: found.length, players };
}

// The player connected now whose shared room is `roomId` with player id `id`, or null. Only for
// someone who shares that same room (`asker`), and only players who let others in the room find them.
function whoIs(asker, roomId, id) {
  if (typeof roomId !== "string" || !roomId || !Number.isInteger(id)) return null;
  if (asker?.status?.room?.id !== roomId) return null;
  for (const [auth, client] of online) {
    const room = client.status?.room;
    if (client !== asker && client.status?.visible && room?.id === roomId && room.me === id) return auth;
  }
  return null;
}

// ── Validation ───────────────────────────────────────────────────────────────
const str = (v, max) => (typeof v === "string" ? v.slice(0, max) : null);
const cleanName = (name) => str(name, 25)?.trim() || "?";

// Only what the friends need to see, with bounded sizes.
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

// The image type from its first bytes, or null if it is not a picture we serve.
function imageType(buf) {
  if (buf.length >= 8 && buf.readUInt32BE(0) === 0x89504e47) return "image/png";
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  if (buf.length >= 6 && buf.toString("ascii", 0, 4) === "GIF8") return "image/gif";
  if (buf.length >= 12 && buf.toString("ascii", 0, 4) === "RIFF" && buf.toString("ascii", 8, 12) === "WEBP") return "image/webp";
  return null;
}

async function verify({ x, y, signature }, nonce) {
  if (![x, y].every((v) => typeof v === "string" && AUTH.test(v))) return false;
  if (typeof signature !== "string" || !/^[A-Za-z0-9_-]{40,200}$/.test(signature)) return false;
  try {
    const key = await subtle.importKey("jwk", { kty: "EC", crv: "P-256", x, y, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, Buffer.from(signature, "base64url"), Buffer.from("hbfriends:" + nonce, "utf8"));
  } catch {
    return false;
  }
}

// ── Avatars ──────────────────────────────────────────────────────────────────
function setAvatar(auth, bytes) {
  const u = user(auth);
  const file = join(AVATAR_DIR, auth);
  if (!bytes) {
    if (!u.avatar) return;
    u.avatar = null;
    try {
      unlinkSync(file);
    } catch {
      // already gone
    }
  } else {
    const type = imageType(bytes);
    if (!type) return false;
    const hash = createHash("sha256").update(bytes).digest("base64url").slice(0, 16);
    if (u.avatar?.hash === hash) return true;
    writeFileSync(file, bytes);
    u.avatar = { hash, type };
  }
  save();
  broadcast(auth, { relations: true });
  for (const [other, ou] of users) if (ou.friends.has(auth) && !isMutual(auth, other)) pushRelations(other);
  return true;
}

// Upload tickets: ticket → { auth, expires }. One use each.
const tickets = new Map();
function newTicket(auth) {
  const now = Date.now();
  for (const [t, v] of tickets) if (v.expires < now) tickets.delete(t);
  const ticket = randomBytes(18).toString("base64url");
  tickets.set(ticket, { auth, expires: now + 60000 });
  return ticket;
}

function readBody(req, max) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    // Past `max` the rest is read and dropped, so the answer (413) still reaches the client.
    req.on("data", (c) => {
      size += c.length;
      if (size <= max) chunks.push(c);
    });
    req.on("end", () => resolve(size > max ? null : Buffer.concat(chunks)));
    req.on("error", () => resolve(null));
  });
}

// ── Servers ──────────────────────────────────────────────────────────────────
const http = createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  res.setHeader("Access-Control-Allow-Origin", "*");
  const match = /^\/avatar\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
  if (req.method === "OPTIONS") {
    res.writeHead(204, { "Access-Control-Allow-Methods": "GET, PUT", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "86400" }).end();
    return;
  }
  if (req.method === "PUT" && match) {
    const ticket = tickets.get(url.searchParams.get("ticket") ?? "");
    if (!ticket || ticket.auth !== match[1] || ticket.expires < Date.now()) {
      res.writeHead(403).end();
      return;
    }
    tickets.delete(url.searchParams.get("ticket"));
    if (Number(req.headers["content-length"]) > MAX_AVATAR) {
      res.writeHead(413, { Connection: "close" }).end();
      req.resume();
      return;
    }
    readBody(req, MAX_AVATAR).then((bytes) => {
      if (!bytes) return res.writeHead(413).end();
      if (!setAvatar(match[1], bytes)) return res.writeHead(415).end();
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ avatar: users.get(match[1])?.avatar?.hash ?? null }));
    });
    return;
  }
  if (req.method === "GET" && match) {
    const avatar = users.get(match[1])?.avatar;
    if (!avatar) {
      res.writeHead(404).end();
      return;
    }
    try {
      const bytes = readFileSync(join(AVATAR_DIR, match[1]));
      res.writeHead(200, {
        "Content-Type": avatar.type,
        "Cache-Control": url.searchParams.get("v") === avatar.hash ? "public, max-age=31536000, immutable" : "no-cache",
        "X-Content-Type-Options": "nosniff",
      });
      res.end(bytes);
    } catch {
      res.writeHead(404).end();
    }
    return;
  }
  if (req.method === "GET" && url.pathname === "/") {
    res.writeHead(200, { "Content-Type": "text/plain" }).end("Amigos presence server: ok\n");
    return;
  }
  res.writeHead(404).end();
});

const wss = new WebSocketServer({ server: http, maxPayload: MAX_TEXT });

wss.on("connection", (ws) => {
  const nonce = randomBytes(24).toString("base64url");
  let client = null;
  let verifying = false;
  ws.isAlive = true;
  ws.on("pong", () => { ws.isAlive = true; });

  // Messages arriving faster than this are dropped.
  let tokens = 20;
  let avatarTokens = 3;
  let directoryAt = 0;
  const refill = setInterval(() => {
    tokens = Math.min(20, tokens + 5);
    avatarTokens = Math.min(3, avatarTokens + 0.1);
  }, 1000);

  const helloTimeout = setTimeout(() => { if (!client) ws.close(4001, "no hello"); }, 15000);
  send(ws, { t: "challenge", nonce });

  ws.on("message", async (raw, isBinary) => {
    if (isBinary || tokens-- <= 0 || raw.length > MAX_TEXT) return;
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (!client) {
      if (msg.t !== "hello" || verifying) return;
      verifying = true;
      if (!(await verify(msg, nonce))) {
        send(ws, { t: "error", message: "Invalid auth signature" });
        ws.close(4003, "bad auth");
        return;
      }
      if (ws.readyState !== ws.OPEN) return;
      clearTimeout(helloTimeout);
      const auth = msg.x;
      // The same player connected again (another window, or a reconnection): keep the new one.
      const previous = online.get(auth);
      if (previous) {
        previous.replaced = true;
        previous.ws.close(4000, "connected elsewhere");
      }
      const u = user(auth);
      const before = u.friends;
      u.name = cleanName(msg.name);
      // The friends who removed this player while it was away are dropped from its list.
      const listed = cleanFriends(msg.friends, auth);
      const gone = [...listed].filter((a) => u.removedBy.has(a));
      for (const a of gone) listed.delete(a);
      u.removedBy = new Set(gone);
      u.friends = listed;
      u.lastSeen = Date.now();
      if (typeof msg.listed === "boolean") u.listed = msg.listed;
      client = { ws, auth, status: cleanStatus(msg.status), publicRoom: msg.publicRoom === true };
      online.set(auth, client);
      save();
      send(ws, { t: "welcome", auth, avatar: u.avatar?.hash ?? null });
      for (const a of gone) send(ws, { t: "unfriended", auth: a });
      // The messages that waited for this player (only from those who are still friends).
      const waiting = u.inbox.filter((m) => isMutual(auth, m.from));
      u.inbox = [];
      if (waiting.length) save();
      for (const m of waiting) send(ws, { t: "dm", ...m });
      // Who sees whom, from the list as it was stored: the friends that are online, and this
      // player for them.
      for (const other of u.friends) if (online.has(other) && isMutual(auth, other)) send(ws, presenceOf(other));
      broadcast(auth, { relations: true });
      friendsChanged(auth, before);
      return;
    }

    const u = users.get(client.auth);
    switch (msg.t) {
      case "friends": {
        const before = u.friends;
        u.friends = cleanFriends(msg.friends, client.auth);
        // Adding someone again lets their requests show up again, and a declined request comes back
        // if the one who sent it removes and adds again: undo the decline on both sides.
        for (const other of u.friends) {
          if (!before.has(other)) {
            u.declined.delete(other);
            u.removedBy.delete(other);
            users.get(other)?.declined.delete(client.auth);
          }
        }
        save();
        friendsChanged(client.auth, before);
        break;
      }
      case "decline": {
        if (typeof msg.from !== "string" || !AUTH.test(msg.from)) break;
        u.declined.add(msg.from);
        save();
        pushRelations(client.auth);
        break;
      }
      case "status":
        client.status = cleanStatus(msg.status);
        broadcast(client.auth);
        break;
      case "name": {
        const name = cleanName(msg.name);
        if (name === u.name) break;
        u.name = name;
        save();
        broadcast(client.auth, { relations: true });
        for (const [other, ou] of users) if (ou.friends.has(client.auth) && !isMutual(client.auth, other)) pushRelations(other);
        break;
      }
      case "avatarClear":
        setAvatar(client.auth, null);
        break;
      case "avatarUpload":
        if (avatarTokens < 1) break;
        avatarTokens--;
        send(ws, { t: "avatarTicket", ticket: newTicket(client.auth) });
        break;
      case "invite": {
        const to = online.get(msg.to);
        const room = client.status?.room;
        if (!to || !room?.id || !isMutual(client.auth, msg.to)) break;
        send(to.ws, { t: "invite", from: client.auth, name: u.name, room });
        break;
      }
      case "listing":
        if (typeof msg.listed === "boolean" && u.listed !== msg.listed) {
          u.listed = msg.listed;
          save();
        }
        if (typeof msg.room === "boolean") client.publicRoom = msg.room;
        break;
      case "directory": {
        const now = Date.now();
        if (now - directoryAt < DIRECTORY_EVERY) break;
        directoryAt = now;
        send(ws, directoryOf(client.auth, msg.q));
        break;
      }
      case "whois": {
        const found = whoIs(client, msg.room, msg.id);
        send(ws, { t: "whois", room: str(msg.room, 40), id: Number.isInteger(msg.id) ? msg.id : null, auth: found, name: found ? nameOf(found) : null });
        break;
      }
      case "dm": {
        const id = typeof msg.id === "string" ? msg.id.slice(0, 40) : null;
        const to = typeof msg.to === "string" ? msg.to : "";
        const text = str(msg.text, MAX_DM)?.trim();
        if (!text) break;
        if (!isMutual(client.auth, to)) {
          send(ws, { t: "dmFailed", id, to });
          break;
        }
        const dm = { from: client.auth, name: u.name, text, at: Date.now() };
        const target = online.get(to);
        if (target) {
          send(target.ws, { t: "dm", ...dm });
        } else {
          const tu = user(to);
          tu.inbox.push(dm);
          if (tu.inbox.length > MAX_INBOX) tu.inbox.splice(0, tu.inbox.length - MAX_INBOX);
          save();
        }
        send(ws, { t: "dmSent", id, to, at: dm.at, queued: !target });
        break;
      }
      case "roomMates": {
        const id = client.status?.room?.id;
        const players = [];
        if (id && client.status.visible) {
          for (const c of online.values()) {
            if (c !== client && c.status?.visible && c.status.room?.id === id) {
              players.push({ auth: c.auth, name: nameOf(c.auth), avatar: avatarOf(c.auth) });
              if (players.length >= 40) break;
            }
          }
        }
        send(ws, { t: "roomMates", players });
        break;
      }
      case "ping":
        send(ws, { t: "pong" });
        break;
    }
  });

  ws.on("close", () => {
    clearTimeout(helloTimeout);
    clearInterval(refill);
    if (!client || client.replaced) return;
    if (online.get(client.auth) !== client) return;
    online.delete(client.auth);
    user(client.auth).lastSeen = Date.now();
    save();
    broadcast(client.auth, { relations: true });
  });
});

// Drops connections that stopped answering.
const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
}, 30000);
wss.on("close", () => clearInterval(heartbeat));

http.listen(PORT, () => console.log(`Amigos presence server on ws://0.0.0.0:${PORT} (avatars on http://0.0.0.0:${PORT}/avatar/<auth>)`));
