// End-to-end tests of the presence server: they start it and connect players to it.
//   npm install && npm test        (Node 22+, for the global WebSocket)
// SERVER_URL=ws://127.0.0.1:8787 npm test runs them against a server that is already running
// (e.g. the Cloudflare version with wrangler dev), except the restart test.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { signWithAuthKey } from "./authIdentity.js";

const { subtle } = globalThis.crypto;
const SERVER = fileURLToPath(new URL("./server.js", import.meta.url));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function newAuthKey() {
  const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await subtle.exportKey("jwk", pair.privateKey);
  return `idkey.${jwk.x}.${jwk.y}.${jwk.d}`;
}

const EXTERNAL = process.env.SERVER_URL?.replace(/\/+$/, "");

// Starts a server on a free port with its own data folder. Returns { url, http, stop }.
async function startServer(dataDir = mkdtempSync(join(tmpdir(), "hbfriends-"))) {
  if (EXTERNAL) return { url: EXTERNAL, http: EXTERNAL.replace(/^ws/, "http"), stop: async () => {} };
  const port = 20000 + Math.floor(Math.random() * 20000);
  const proc = spawn(process.execPath, [SERVER], {
    env: { ...process.env, PORT: String(port), DATA_DIR: dataDir },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise((resolve, reject) => {
    proc.stdout.once("data", resolve);
    proc.once("exit", (code) => reject(new Error("server exited " + code)));
  });
  return {
    dataDir,
    url: `ws://127.0.0.1:${port}`,
    http: `http://127.0.0.1:${port}`,
    // Waits a bit first, so the data (saved 500 ms after a change) is on disk.
    stop: async () => {
      await sleep(700);
      proc.kill();
      await new Promise((r) => proc.once("exit", r));
    },
  };
}

// A player connected to the server: keeps what it receives.
async function player(server, name, { friends = [], status = { screen: "roomList", room: null }, key = null, hello = {} } = {}) {
  key ??= await newAuthKey();
  const ws = new WebSocket(server.url);
  const inbox = [];
  ws.onmessage = async (e) => {
    const msg = JSON.parse(e.data);
    if (msg.t === "challenge") {
      const s = await signWithAuthKey(key, "hbfriends:" + msg.nonce);
      ws.send(JSON.stringify({ t: "hello", x: s.x, y: s.y, signature: s.signature, name, friends, status, ...hello }));
      return;
    }
    inbox.push(msg);
  };
  const p = {
    key, inbox, ws, name,
    auth: key.split(".")[1],
    send: (msg) => ws.send(typeof msg === "string" || msg instanceof Uint8Array ? msg : JSON.stringify(msg)),
    // Waits until a message matching `fn` arrives (looking at the ones not taken yet) and takes it,
    // with the ones before it.
    async next(fn, ms = 3000) {
      const end = Date.now() + ms;
      for (;;) {
        const i = inbox.findIndex(fn);
        if (i >= 0) return inbox.splice(0, i + 1).pop();
        if (Date.now() > end) throw new Error(`${name}: timed out; got ${JSON.stringify(inbox)}`);
        await sleep(20);
      }
    },
    // The last relations message, after things settle.
    async relations() {
      await sleep(150);
      const all = inbox.filter((m) => m.t === "relations");
      return all[all.length - 1];
    },
    // The last presence of `auth`, after things settle.
    async presenceOf(auth) {
      await sleep(150);
      const all = inbox.filter((m) => m.t === "presence" && m.auth === auth);
      return all[all.length - 1];
    },
    close: () => new Promise((r) => { ws.onclose = r; ws.close(); }),
  };
  p.welcome = await p.next((m) => m.t === "welcome");
  return p;
}

const authsOf = (list) => list.map((f) => f.auth ?? f).sort();

// Uploads an avatar the way the plugin does: asks for a ticket, then PUTs the bytes.
async function uploadAvatar(server, p, bytes) {
  p.send({ t: "avatarUpload" });
  const { ticket } = await p.next((m) => m.t === "avatarTicket");
  return fetch(`${server.http}/avatar/${p.auth}?ticket=${ticket}`, { method: "PUT", body: bytes });
}

test("presence server", async (t) => {
  const server = await startServer();
  t.after(() => server.stop());

  await t.test("a bad signature is refused, and a signature for another challenge too", async () => {
    const ws = new WebSocket(server.url);
    const closed = new Promise((r) => { ws.onclose = (e) => r(e.code); });
    const key = await newAuthKey();
    ws.onmessage = async (e) => {
      const msg = JSON.parse(e.data);
      if (msg.t !== "challenge") return;
      const s = await signWithAuthKey(key, "hbfriends:another-nonce");
      ws.send(JSON.stringify({ t: "hello", x: s.x, y: s.y, signature: s.signature, friends: [] }));
    };
    assert.equal(await closed, 4003);
  });

  await t.test("adding someone is a request: nothing is shared until they accept", async () => {
    const ana = await player(server, "Ana");
    const bob = await player(server, "Bob", { status: { screen: "game", room: { name: "Futsal 3v3", id: "abc123", players: 4, maxPlayers: 6 } } });

    ana.send({ t: "friends", friends: [bob.auth] });
    const forBob = await bob.relations();
    assert.deepEqual(forBob.incoming.map((r) => [r.auth, r.name]), [[ana.auth, "Ana"]]);
    assert.deepEqual(forBob.friends, []);
    const forAna = await ana.relations();
    assert.deepEqual(forAna.outgoing, [bob.auth]);
    assert.deepEqual(forAna.friends, []);
    assert.equal(ana.inbox.some((m) => m.t === "presence" && m.online), false, "Ana must not see Bob before he accepts");

    // Bob accepts by adding Ana.
    bob.send({ t: "friends", friends: [ana.auth] });
    const seenByAna = await ana.presenceOf(bob.auth);
    assert.equal(seenByAna.online, true);
    assert.equal(seenByAna.status.room.name, "Futsal 3v3");
    assert.equal(seenByAna.status.room.id, "abc123");
    assert.equal((await bob.presenceOf(ana.auth)).online, true);
    const anaList = await ana.relations();
    assert.deepEqual(authsOf(anaList.friends), [bob.auth]);
    assert.deepEqual(anaList.outgoing, []);
    assert.equal(anaList.friends[0].online, true);
    assert.deepEqual((await bob.relations()).incoming, []);

    // Room changes reach the friend.
    ana.send({ t: "status", status: { screen: "game", room: { name: "Real Soccer", id: "zzz", players: 2 } } });
    assert.equal((await bob.presenceOf(ana.auth)).status.room.name, "Real Soccer");

    // Going offline: presence and "last seen".
    await ana.close();
    assert.equal((await bob.presenceOf(ana.auth)).online, false);
    const afterLeave = (await bob.relations()).friends.find((f) => f.auth === ana.auth);
    assert.equal(afterLeave.online, false);
    assert.ok(afterLeave.lastSeen > Date.now() - 5000);

    // Reconnecting: still friends (the server keeps it), and Bob shows up right away.
    const ana2 = await player(server, "Ana", { friends: [bob.auth], key: ana.key });
    assert.equal((await ana2.presenceOf(bob.auth)).online, true);
    assert.equal((await bob.presenceOf(ana.auth)).online, true);

    // Removing a friend ends it on both sides: Ana is told to drop Bob, and nobody is left with a
    // request (Bob does not see one from Ana, Ana has none pending to Bob).
    bob.send({ t: "friends", friends: [] });
    await ana2.next((m) => m.t === "unfriended" && m.auth === bob.auth);
    assert.equal((await ana2.presenceOf(bob.auth)).online, false);
    const anaNow = await ana2.relations();
    assert.deepEqual([anaNow.friends, anaNow.incoming, anaNow.outgoing], [[], [], []]);
    const bobNow = await bob.relations();
    assert.deepEqual([bobNow.friends, bobNow.incoming, bobNow.outgoing], [[], [], []]);
    // Adding again is a new request, which works as usual.
    bob.send({ t: "friends", friends: [ana.auth] });
    assert.deepEqual((await ana2.relations()).incoming.map((r) => r.auth), [bob.auth]);
    await ana2.close();
    await bob.close();
  });

  await t.test("removing a friend who is offline: their list drops you when they come back", async () => {
    const ivy = await player(server, "Ivy");
    const joe = await player(server, "Joe", { friends: [ivy.auth] });
    ivy.send({ t: "friends", friends: [joe.auth] });
    await joe.next((m) => m.t === "presence" && m.auth === ivy.auth && m.online);
    await ivy.close();
    joe.send({ t: "friends", friends: [] });
    assert.deepEqual((await joe.relations()).incoming, []);
    // Ivy's saved list still has Joe: the server drops him and tells her to forget him.
    const ivy2 = await player(server, "Ivy", { friends: [joe.auth], key: ivy.key });
    await ivy2.next((m) => m.t === "unfriended" && m.auth === joe.auth);
    const ivyNow = await ivy2.relations();
    assert.deepEqual([ivyNow.friends, ivyNow.outgoing], [[], []]);
    assert.deepEqual((await joe.relations()).incoming, []);
    // And next time (her list without Joe) nothing is left over: Joe can send a new request.
    await ivy2.close();
    const ivy3 = await player(server, "Ivy", { friends: [], key: ivy.key });
    joe.send({ t: "friends", friends: [ivy.auth] });
    assert.deepEqual((await ivy3.relations()).incoming.map((r) => r.auth), [joe.auth]);
    await ivy3.close();
    await joe.close();
  });

  await t.test("a request waits for someone who is offline, and they can decline it", async () => {
    const carlKey = await newAuthKey();
    const carlAuth = carlKey.split(".")[1];
    const dana = await player(server, "Dana", { friends: [carlAuth] });
    await dana.close();

    const carl = await player(server, "Carl", { key: carlKey });
    const list = await carl.relations();
    assert.deepEqual(list.incoming.map((r) => [r.auth, r.name]), [[dana.auth, "Dana"]]);

    carl.send({ t: "decline", from: dana.auth });
    assert.deepEqual((await carl.relations()).incoming, []);
    await carl.close();

    // Still declined after reconnecting.
    const carl2 = await player(server, "Carl", { key: carlKey });
    assert.deepEqual((await carl2.relations()).incoming, []);

    // Dana cancels and sends it again: it comes back.
    const dana2 = await player(server, "Dana", { friends: [carlAuth], key: dana.key });
    dana2.send({ t: "friends", friends: [] });
    await sleep(100);
    dana2.send({ t: "friends", friends: [carlAuth] });
    const again = await carl2.relations();
    assert.deepEqual(again.incoming.map((r) => r.auth), [dana.auth]);
    await carl2.close();
    await dana2.close();
  });

  await t.test("cancelling a request takes it away from the other one", async () => {
    const eve = await player(server, "Eve");
    const finn = await player(server, "Finn");
    eve.send({ t: "friends", friends: [finn.auth] });
    assert.equal((await finn.relations()).incoming.length, 1);
    eve.send({ t: "friends", friends: [] });
    assert.deepEqual((await finn.relations()).incoming, []);
    await eve.close();
    await finn.close();
  });

  await t.test("avatars: friends get the hash and download it; only pictures are taken", async () => {
    const gif = Buffer.from("R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==", "base64");
    const gus = await player(server, "Gus");
    const hana = await player(server, "Hana", { friends: [gus.auth] });
    gus.send({ t: "friends", friends: [hana.auth] });
    await hana.presenceOf(gus.auth);

    // Without a ticket, or with someone else's, it is refused.
    assert.equal((await fetch(`${server.http}/avatar/${gus.auth}?ticket=nope`, { method: "PUT", body: gif })).status, 403);
    hana.send({ t: "avatarUpload" });
    const hanaTicket = (await hana.next((m) => m.t === "avatarTicket")).ticket;
    assert.equal((await fetch(`${server.http}/avatar/${gus.auth}?ticket=${hanaTicket}`, { method: "PUT", body: gif })).status, 403);

    gus.send({ t: "avatarUpload" });
    const { ticket } = await gus.next((m) => m.t === "avatarTicket");
    assert.equal((await fetch(`${server.http}/avatar/${gus.auth}?ticket=${ticket}`, { method: "PUT", body: gif })).status, 200);
    // A ticket works once.
    assert.equal((await fetch(`${server.http}/avatar/${gus.auth}?ticket=${ticket}`, { method: "PUT", body: gif })).status, 403);
    const p = await hana.next((m) => m.t === "presence" && m.auth === gus.auth && m.avatar);
    const res = await fetch(`${server.http}/avatar/${gus.auth}?v=${p.avatar}`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "image/gif");
    assert.deepEqual(Buffer.from(await res.arrayBuffer()), gif);
    assert.equal((await hana.relations()).friends.find((f) => f.auth === gus.auth).avatar, p.avatar);

    // The same avatar again changes nothing; reconnecting tells Gus which one the server has.
    await gus.close();
    const gus2 = await player(server, "Gus", { friends: [hana.auth], key: gus.key });
    assert.equal(gus2.welcome.avatar, p.avatar);

    // Not a picture: refused, the old one stays.
    assert.equal((await uploadAvatar(server, gus2, new TextEncoder().encode("<script>alert(1)</script>"))).status, 415);
    // A big GIF (the client takes up to 10 MB) is shared, whole.
    const large = new Uint8Array(6 * 1024 * 1024);
    large.set(gif);
    large[large.length - 1] = 7;
    const largeRes = await uploadAvatar(server, gus2, large);
    assert.equal(largeRes.status, 200);
    const back = new Uint8Array(await (await fetch(`${server.http}/avatar/${gus.auth}`)).arrayBuffer());
    assert.equal(back.length, large.length);
    assert.equal(back[back.length - 1], 7);
    // Too big: refused.
    const big = new Uint8Array(10 * 1024 * 1024 + 10);
    big.set(gif);
    assert.equal((await uploadAvatar(server, gus2, big)).status, 413);
    assert.equal((await fetch(`${server.http}/avatar/${gus.auth}`)).headers.get("content-type"), "image/gif");

    // Removing it.
    gus2.send({ t: "avatarClear" });
    const cleared = await hana.next((m) => m.t === "presence" && m.auth === gus.auth && m.avatar === null);
    assert.equal(cleared.avatar, null);
    assert.equal((await fetch(`${server.http}/avatar/${gus.auth}`)).status, 404);
    await gus2.close();
    await hana.close();
  });

  await t.test("invites: a friend in a room can invite a friend who is online, nobody else", async () => {
    const room = { name: "Futsal", id: "abc123", password: false, players: 3, maxPlayers: 8, host: false };
    const kai = await player(server, "Kai", { status: { screen: "game", room } });
    const lia = await player(server, "Lia", { friends: [kai.auth] });
    const stranger = await player(server, "Max", { friends: [kai.auth] });
    kai.send({ t: "friends", friends: [lia.auth] });
    await lia.next((m) => m.t === "presence" && m.auth === kai.auth && m.online);
    kai.send({ t: "invite", to: lia.auth });
    const invite = await lia.next((m) => m.t === "invite");
    assert.equal(invite.from, kai.auth);
    assert.equal(invite.name, "Kai");
    assert.equal(invite.room.id, "abc123");
    // Not to someone who is not a friend, and not from someone who is not in a room.
    kai.send({ t: "invite", to: stranger.auth });
    lia.send({ t: "invite", to: kai.auth });
    await sleep(400);
    assert.equal(stranger.inbox.some((m) => m.t === "invite"), false);
    assert.equal(kai.inbox.some((m) => m.t === "invite"), false);
    await Promise.all([kai.close(), lia.close(), stranger.close()]);
  });

  await t.test("private messages: to a friend online, kept for one offline, never to a stranger", async () => {
    const ned = await player(server, "Ned");
    const ora = await player(server, "Ora", { friends: [ned.auth] });
    const max = await player(server, "Max", { friends: [ned.auth] });
    ned.send({ t: "friends", friends: [ora.auth] });
    await ora.next((m) => m.t === "presence" && m.auth === ned.auth && m.online);
    ned.send({ t: "dm", to: ora.auth, text: "  hola  ", id: "a1" });
    const got = await ora.next((m) => m.t === "dm");
    assert.deepEqual([got.from, got.name, got.text], [ned.auth, "Ned", "hola"]);
    const sent = await ned.next((m) => m.t === "dmSent");
    assert.deepEqual([sent.id, sent.to, sent.queued], ["a1", ora.auth, false]);
    // Too long: cut. Empty: ignored.
    ned.send({ t: "dm", to: ora.auth, text: "x".repeat(500), id: "a2" });
    assert.equal((await ora.next((m) => m.t === "dm")).text.length, 300);
    ned.send({ t: "dm", to: ora.auth, text: "   ", id: "a3" });
    // Not to someone who is not a friend (Max only sent a request).
    ned.send({ t: "dm", to: max.auth, text: "hola", id: "b1" });
    assert.equal((await ned.next((m) => m.t === "dmFailed")).id, "b1");
    max.send({ t: "dm", to: ned.auth, text: "hola", id: "c1" });
    assert.equal((await max.next((m) => m.t === "dmFailed")).id, "c1");
    await sleep(300);
    assert.equal(ned.inbox.some((m) => m.t === "dm"), false);
    // Offline: kept, in order, and given when Ora connects (only once).
    await ora.close();
    ned.send({ t: "dm", to: ora.auth, text: "uno", id: "d1" });
    ned.send({ t: "dm", to: ora.auth, text: "dos", id: "d2" });
    assert.equal((await ned.next((m) => m.t === "dmSent" && m.id === "d2")).queued, true);
    const ora2 = await player(server, "Ora", { friends: [ned.auth], key: ora.key });
    assert.equal((await ora2.next((m) => m.t === "dm")).text, "uno");
    assert.equal((await ora2.next((m) => m.t === "dm")).text, "dos");
    await ora2.close();
    const ora3 = await player(server, "Ora", { friends: [ned.auth], key: ora.key });
    await sleep(400);
    assert.equal(ora3.inbox.some((m) => m.t === "dm"), false);
    await Promise.all([ned.close(), ora3.close(), max.close()]);
  });

  await t.test("room mates: players of the plugin in the same room find each other, if they allow it", async () => {
    const room = (id) => ({ screen: "game", room: { name: "Sala", id, players: 4, maxPlayers: 8 }, visible: true });
    const pia = await player(server, "Pia", { status: room("sala1") });
    const quin = await player(server, "Quin", { status: room("sala1") });
    const ray = await player(server, "Ray", { status: room("sala2") });
    const hidden = await player(server, "Sol", { status: { ...room("sala1"), visible: false } });
    pia.send({ t: "roomMates" });
    const list = await pia.next((m) => m.t === "roomMates");
    assert.deepEqual(list.players.map((p) => p.name), ["Quin"]);
    assert.equal(list.players[0].auth, quin.auth);
    // Not visible yourself: you do not see the others either.
    hidden.send({ t: "roomMates" });
    assert.deepEqual((await hidden.next((m) => m.t === "roomMates")).players, []);
    // Out of the room (or not sharing it): nobody.
    quin.send({ t: "status", status: { screen: "roomList", room: null, visible: true } });
    await sleep(200);
    pia.send({ t: "roomMates" });
    assert.deepEqual((await pia.next((m) => m.t === "roomMates")).players, []);
    await Promise.all([pia.close(), quin.close(), ray.close(), hidden.close()]);
  });

  await t.test("bad data is cleaned: own auth, invalid auths, long names, bad room ids", async () => {
    const ivy = await player(server, "x".repeat(60));
    const jack = await player(server, "Jack");
    ivy.send({ t: "friends", friends: [ivy.auth, "nope", 42, jack.auth] });
    jack.send({ t: "friends", friends: [ivy.auth] });
    const list = await jack.relations();
    assert.equal(list.friends[0].name.length, 25);
    ivy.send({ t: "status", status: { screen: "game", room: { name: "y".repeat(200), id: "bad id/../", players: 500 } } });
    const p = await jack.next((m) => m.t === "presence" && m.auth === ivy.auth && m.status?.room);
    assert.equal(p.status.room.name.length, 60);
    assert.equal(p.status.room.id, null);
    assert.equal(p.status.room.players, 99);
    assert.deepEqual(authsOf((await ivy.relations()).friends), [jack.auth]);
    await ivy.close();
    await jack.close();
  });
});

test("friendships, requests and avatars survive a server restart", { skip: !!EXTERNAL && "external server" }, async () => {
  const first = await startServer();
  const kim = await player(first, "Kim");
  const leo = await player(first, "Leo", { friends: [kim.auth] });
  kim.send({ t: "friends", friends: [leo.auth] });
  const mia = await player(first, "Mia", { friends: [kim.auth] });
  await kim.relations();
  await Promise.all([kim.close(), leo.close(), mia.close()]);
  await first.stop();

  const second = await startServer(first.dataDir);
  try {
    const kim2 = await player(second, "Kim", { friends: [leo.auth], key: kim.key });
    const list = await kim2.relations();
    assert.deepEqual(authsOf(list.friends), [leo.auth]);
    assert.deepEqual(list.incoming.map((r) => r.auth), [mia.auth]);
    await kim2.close();
  } finally {
    await second.stop();
  }
});

test("public list: only the players who join it", async (t) => {
  const server = await startServer();
  t.after(() => server.stop());
  const room = { name: "Futsal x4", id: "room42", players: 5, maxPlayers: 8, password: false };
  const nina = await player(server, "Nina", { status: { screen: "game", room }, hello: { listed: true } });
  const omar = await player(server, "Omar");
  const old = await player(server, "Viejo"); // an older plugin: never says `listed`
  const pia = await player(server, "Pia", { hello: { listed: true } });
  await pia.close(); // offline: still listed, after the ones online

  omar.send({ t: "directory" });
  let list = await omar.next((m) => m.t === "directory");
  const mine = (l) => l.players.filter((p) => [nina.auth, pia.auth, omar.auth, old.auth].includes(p.auth));
  assert.deepEqual(mine(list).map((p) => [p.name, p.online]), [["Nina", true], ["Pia", false]], "only who joined, online first");
  assert.equal(mine(list)[0].room, null, "the room is not public unless the player says so");
  assert.equal(typeof mine(list)[1].lastSeen, "number");

  // Nina shows her room; Pia comes back and leaves the list; Omar joins it.
  nina.send({ t: "listing", room: true });
  const pia2 = await player(server, "Pia", { key: pia.key });
  pia2.send({ t: "listing", listed: false });
  omar.send({ t: "listing", listed: true });
  await sleep(2100); // one request every 2 s
  nina.send({ t: "directory" });
  list = await nina.next((m) => m.t === "directory");
  assert.deepEqual(mine(list).map((p) => p.name).sort(), ["Omar"]);
  omar.send({ t: "directory" });
  list = await omar.next((m) => m.t === "directory");
  assert.deepEqual(mine(list).map((p) => p.name), ["Nina"]);
  assert.equal(mine(list)[0].room?.id, "room42");

  // A second request right away is ignored; a search later only finds the matching names.
  omar.send({ t: "directory", q: "nin" });
  await sleep(300);
  assert.equal(omar.inbox.some((m) => m.t === "directory"), false);
  await sleep(1800);
  omar.send({ t: "directory", q: "NIN" });
  list = await omar.next((m) => m.t === "directory");
  assert.deepEqual(list.players.map((p) => p.name), ["Nina"]);

  // Leaving the list is kept between connections.
  await pia2.close();
  const pia3 = await player(server, "Pia", { key: pia.key });
  await sleep(2100);
  omar.send({ t: "directory", q: "pia" });
  assert.deepEqual((await omar.next((m) => m.t === "directory")).players, []);
  await pia3.close();
  await Promise.all([nina.close(), omar.close(), old.close()]);
});

test("whois: only for players of the same room, about players who let the room find them", async (t) => {
  const server = await startServer();
  t.after(() => server.stop());
  const room = (me, visible = true) => ({ screen: "game", room: { name: "Sala", id: "rm7", players: 4, maxPlayers: 6, me }, visible });
  const quin = await player(server, "Quin", { status: room(1) });
  const rita = await player(server, "Rita", { status: room(2) });
  const tom = await player(server, "Tom", { status: room(4, false) }); // aparecerEnSala off
  const sol = await player(server, "Sol", { status: { screen: "game", room: { name: "Otra", id: "rm8", players: 2, maxPlayers: 4, me: 1 }, visible: true } });

  quin.send({ t: "whois", room: "rm7", id: 2 });
  assert.deepEqual(await quin.next((m) => m.t === "whois"), { t: "whois", room: "rm7", id: 2, auth: rita.auth, name: "Rita" });
  quin.send({ t: "whois", room: "rm7", id: 3 });
  assert.equal((await quin.next((m) => m.t === "whois")).auth, null, "nobody with that id");
  quin.send({ t: "whois", room: "rm7", id: 4 });
  assert.equal((await quin.next((m) => m.t === "whois")).auth, null, "Tom does not let the room find him");
  sol.send({ t: "whois", room: "rm7", id: 2 });
  assert.equal((await sol.next((m) => m.t === "whois")).auth, null, "Sol is not in that room");
  quin.send({ t: "whois", room: "rm8", id: 1 });
  assert.equal((await quin.next((m) => m.t === "whois")).auth, null, "nor is Quin in Sol's");
  await Promise.all([quin.close(), rita.close(), tom.close(), sol.close()]);
});
