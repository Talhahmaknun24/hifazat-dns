// Hifazat DNS — নিজের DoH engine (Cloudflare Worker, free plan)
// Endpoint: /dns-query  (RFC 8484 GET + POST)
// Params: adult=1 ads=1 tracker=1 safe=1 block=a.com,b.com allow=c.com
// Category অনুযায়ী upstream profile বেছে নেয় (family/adguard) + নিজের তালিকা,
// যাতে free plan-এর CPU limit-এর মধ্যে থাকে।

const UPSTREAMS = {
  plain: "https://cloudflare-dns.com/dns-query",
  adult: "https://family.cloudflare-dns.com/dns-query", // malware + adult block
  ads: "https://dns.adguard-dns.com/dns-query",        // ads + tracker block
  family: "https://family.adguard-dns.com/dns-query",  // ads + tracker + adult + safesearch
};

// ছোট embedded তালিকা: সবচেয়ে পরিচিত বিজ্ঞাপন/tracker domain (category চালু থাকলে)
const EMBEDDED_ADS = new Set([
  "doubleclick.net","googlesyndication.com","googleadservices.com","adservice.google.com",
  "pagead2.googlesyndication.com","ads.yahoo.com","advertising.com","adnxs.com",
  "scorecardresearch.com","quantserve.com","outbrain.com","taboola.com","criteo.com",
  "amazon-adsystem.com","moatads.com","pubmatic.com","rubiconproject.com","openx.net",
  "smartadserver.com","adsrvr.org","bidswitch.net","casalemedia.com","yieldmo.com",
]);
const EMBEDDED_TRACKER = new Set([
  "google-analytics.com","googletagmanager.com","connect.facebook.net","graph.facebook.com",
  "analytics.twitter.com","ads-twitter.com","hotjar.com","mixpanel.com","segment.io",
  "amplitude.com","fullstory.com","clarity.ms","mc.yandex.ru","bat.bing.com",
  "snap.licdn.com","analytics.tiktok.com","business-api.tiktok.com",
]);

function parseQuestion(buf) {
  if (buf.length < 12) return null;
  let off = 12; const labels = [];
  while (off < buf.length) {
    const len = buf[off];
    if (len === 0) { off++; break; }
    if (len & 0xc0) return null;
    labels.push(new TextDecoder().decode(buf.slice(off + 1, off + 1 + len)));
    off += 1 + len;
  }
  if (off + 4 > buf.length) return null;
  const qtype = (buf[off] << 8) | buf[off + 1];
  return { name: labels.join(".").toLowerCase(), qtype, qEnd: off + 4 };
}

function suffixMatch(set, name) {
  let n = name;
  while (true) {
    if (set.has(n)) return true;
    const i = n.indexOf(".");
    if (i < 0) return false;
    n = n.slice(i + 1);
  }
}

function blockedResponse(query, q) {
  // NXDOMAIN উত্তর: header copy, QR=1, RCODE=3, question অংশ 그대로
  const out = new Uint8Array(q.qEnd);
  out.set(query.slice(0, q.qEnd));
  out[2] = 0x81; out[3] = 0x83; // response, RD, RA, NXDOMAIN
  out[6] = 0; out[7] = 0; out[8] = 0; out[9] = 0; out[10] = 0; out[11] = 0;
  return out;
}

function pickUpstream(p) {
  if (p.get("safe") === "1") return UPSTREAMS.family; // SafeSearch + restricted YouTube
  const adult = p.get("adult") === "1";
  const ads = p.get("ads") === "1" || p.get("tracker") === "1";
  if (adult && ads) return UPSTREAMS.family;
  if (adult) return UPSTREAMS.adult;
  if (ads) return UPSTREAMS.ads;
  return UPSTREAMS.plain;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/" || url.pathname === "/health") {
      return new Response("Hifazat DNS চলছে। DoH endpoint: /dns-query", {
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
    if (url.pathname !== "/dns-query") return new Response("Not found", { status: 404 });

    let query;
    if (request.method === "POST") {
      query = new Uint8Array(await request.arrayBuffer());
    } else {
      const dns = url.searchParams.get("dns");
      if (!dns) return new Response("dns param নেই", { status: 400 });
      const b64 = dns.replace(/-/g, "+").replace(/_/g, "/");
      const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
      query = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    }
    const q = parseQuestion(query);
    if (!q) return new Response("খারাপ DNS query", { status: 400 });

    const p = url.searchParams;
    const allow = new Set((p.get("allow") || "").split(",").filter(Boolean));
    const block = new Set((p.get("block") || "").split(",").filter(Boolean));
    const allowed = suffixMatch(allow, q.name);
    if (!allowed) {
      if (suffixMatch(block, q.name)) return doh(blockedResponse(query, q), "custom");
      if (p.get("ads") === "1" && suffixMatch(EMBEDDED_ADS, q.name))
        return doh(blockedResponse(query, q), "ads");
      if (p.get("tracker") === "1" && suffixMatch(EMBEDDED_TRACKER, q.name))
        return doh(blockedResponse(query, q), "tracker");
    }

    const upstream = pickUpstream(p);
    const resp = await fetch(upstream, {
      method: "POST",
      headers: { "content-type": "application/dns-message", accept: "application/dns-message" },
      body: query,
    });
    const body = new Uint8Array(await resp.arrayBuffer());
    return doh(body, "upstream");
  },
};

function doh(bytes, via) {
  return new Response(bytes, {
    headers: {
      "content-type": "application/dns-message",
      "cache-control": "max-age=60",
      "x-hifazat-via": via,
    },
  });
}
