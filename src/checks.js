// Email DNS checks: MX, SPF (with the RFC 7208 lookup count), DMARC, DKIM, MTA-STS, TLS-RPT, BIMI and blocklists.
// Every DNS call goes through a small resolver object so the logic can be tested without the network.
import { Resolver } from "node:dns/promises";
import { readFileSync } from "node:fs";

const DATA = JSON.parse(readFileSync(new URL("../data/services.json", import.meta.url), "utf8"));
export const SITE = "https://mailvetted.com";
const UTM = "utm_source=github-action&utm_medium=integration";
export const link = (path, extra = "") => `${SITE}${path}${path.includes("?") ? "&" : "?"}${UTM}${extra}`;

// Selectors tried when the user doesn't name theirs: the ones email services document (open data) plus common defaults.
export const DEFAULT_SELECTORS = [...new Set(["default", "dkim", "k1", "mandrill", "zmail", "smtpapi", "mailjet",
  ...DATA.dkim_selectors])];

const DOMAIN_LISTS = [
  { zone: "dbl.spamhaus.org", name: "Spamhaus DBL", test: "dbltest.com" },
  { zone: "multi.surbl.org", name: "SURBL", test: "test.surbl.org" },
];
const IP_LISTS = [
  { zone: "zen.spamhaus.org", name: "Spamhaus ZEN", info: ["127.0.0.10", "127.0.0.11"] }, // PBL: dynamic range, not a penalty
  { zone: "b.barracudacentral.org", name: "Barracuda" },
  { zone: "bl.spamcop.net", name: "SpamCop" },
  { zone: "dnsbl-1.uceprotect.net", name: "UCEPROTECT L1" },
];
// Spamhaus answers these when it refuses the query (public resolver, over limit, bad query): the list wasn't checked.
const REFUSED = /^127\.255\.255\.\d+$/;
// Big mailbox providers: their outbound IPs are not the customer's to fix.
const BIG_MX = /(google\.com|googlemail\.com|outlook\.com|protection\.outlook\.com|yahoodns\.net|zoho\.(com|eu|in)|icloud\.com|mail\.protection)\.?$/i;

export function makeResolver(server) {
  const r = new Resolver({ timeout: 4000, tries: 2 });
  if (server) r.setServers([server]);
  return {
    txt: async (name) => (await r.resolveTxt(name)).map((parts) => parts.join("")),
    mx: (name) => r.resolveMx(name),
    a: (name) => r.resolve4(name),
  };
}

// NODATA / NXDOMAIN mean "no record"; anything else (timeout, SERVFAIL) is a real error we report as such.
const EMPTY = new Set(["ENODATA", "ENOTFOUND", "NXDOMAIN", "ENONAME"]);
async function q(fn, name) {
  try {
    return { ok: true, value: await fn(name) };
  } catch (e) {
    if (EMPTY.has(e.code)) return { ok: true, value: [], nx: e.code === "ENOTFOUND" || e.code === "NXDOMAIN" };
    return { ok: false, error: e.code || e.message };
  }
}

const finding = (level, id, title, detail = "", fix = "") => ({ level, id, title, detail, fix });

export function normalizeDomain(input) {
  let d = String(input || "").trim().toLowerCase();
  d = d.replace(/^[a-z]+:\/\//, "").replace(/[/?#].*$/, "").replace(/^.*@/, "").replace(/\.$/, "");
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/.test(d)) return null;
  return d;
}

export function serviceForInclude(host) {
  return DATA.spf_includes[String(host).toLowerCase().replace(/\.$/, "")] || null;
}

// ---------- SPF ----------

const LOOKUP_MECHS = new Set(["include", "a", "mx", "ptr", "exists"]);

export function parseSpf(record) {
  const terms = record.trim().split(/\s+/).slice(1);
  return terms.map((t) => {
    const m = /^([+\-~?]?)([a-z][a-z0-9_.-]*)(?:[:=](.*))?$/i.exec(t);
    if (!m) return { raw: t, bad: true };
    return { raw: t, qual: m[1] || "+", name: m[2].toLowerCase(), value: m[3] || "", modifier: t.includes("=") && !t.includes(":") };
  });
}

// Walks includes and redirects the way a receiving server would, counting DNS lookups (limit 10) and
// void lookups (limit 2). Returns the count, the services found and any problems.
export async function walkSpf(r, domain, record) {
  const state = { lookups: 0, voids: 0, services: [], problems: [], ips: [], hosts: [], seen: new Set([domain]) };
  await walk(r, domain, record, state, 0);
  return state;
}

async function walk(r, domain, record, st, depth) {
  const terms = parseSpf(record);
  const hasAll = terms.some((t) => t.name === "all");
  for (const t of terms) {
    if (t.bad) { st.problems.push(`"${t.raw}" is not valid SPF syntax (in ${domain})`); continue; }
    const isRedirect = t.modifier && t.name === "redirect";
    if (!LOOKUP_MECHS.has(t.name) && !isRedirect) {
      if (depth === 0 && t.name === "ip4" && t.qual !== "-") st.ips.push(t.value);
      continue;
    }
    if (isRedirect && hasAll) continue; // ignored when "all" is present
    st.lookups++;
    if (t.name === "ptr") st.problems.push(`"ptr" is deprecated (RFC 7208 5.5) and slow; replace it with ip4/include (in ${domain})`);
    const target = (t.value || domain).replace(/\/\d+$/, "").toLowerCase();
    if (/%\{/.test(target)) continue; // macros can't be resolved without a sender
    if (t.name === "include" || isRedirect) {
      const svc = serviceForInclude(target);
      if (svc && !st.services.some((s) => s.name === svc.name)) st.services.push({ ...svc, include: target });
      if (st.seen.has(target)) { st.problems.push(`${target} is included more than once (loop or duplicate)`); continue; }
      st.seen.add(target);
      if (depth > 9) continue;
      const res = await q(r.txt, target);
      if (!res.ok) { st.problems.push(`could not read SPF of ${target} (${res.error})`); continue; }
      const spf = res.value.filter((v) => /^v=spf1(\s|$)/i.test(v));
      if (spf.length === 0) {
        st.voids++;
        st.problems.push(`${t.name === "include" ? "include" : "redirect"}:${target} has no SPF record: receivers return a permanent error`);
        continue;
      }
      await walk(r, target, spf[0], st, depth + 1);
    } else if (depth === 0 && (t.name === "a" || t.name === "mx")) {
      st.hosts.push({ kind: t.name, host: target });
    }
  }
}

function checkSpf(records, walked) {
  const out = [];
  const fix = link("/tools/spf-record-generator");
  if (records.length === 0) {
    out.push(finding("error", "spf_missing", "No SPF record", "Receivers can't tell which servers may send for this domain.", fix));
    return out;
  }
  if (records.length > 1) {
    out.push(finding("error", "spf_multiple", `${records.length} SPF records`, "Only one v=spf1 record is allowed; receivers treat this as a permanent error. Merge them into one.", fix));
  }
  const terms = parseSpf(records[0]);
  const all = terms.find((t) => t.name === "all");
  const redirect = terms.some((t) => t.modifier && t.name === "redirect");
  if (all?.qual === "+") out.push(finding("error", "spf_pass_all", "SPF ends with +all", "Anyone on the internet may send as this domain. Use ~all or -all.", fix));
  else if (all?.qual === "?") out.push(finding("warning", "spf_neutral_all", "SPF ends with ?all", "Neutral gives no protection; use ~all or -all.", fix));
  else if (!all && !redirect) out.push(finding("warning", "spf_no_all", "SPF has no \"all\" at the end", "Mail from any other server is treated as neutral. Add ~all or -all.", fix));
  if (walked.lookups > 10) {
    out.push(finding("error", "spf_too_many_lookups", `SPF needs ${walked.lookups} DNS lookups (limit 10)`,
      "Receivers stop at 10 and SPF fails for all your mail. Remove unused includes or replace some with ip4 ranges.", link("/spf-records")));
  } else if (walked.lookups >= 9) {
    out.push(finding("warning", "spf_near_limit", `SPF uses ${walked.lookups} of 10 DNS lookups`, "One more service will break SPF.", link("/spf-records")));
  }
  if (walked.voids > 2) out.push(finding("error", "spf_void", `${walked.voids} SPF lookups return nothing (limit 2)`, "", fix));
  for (const p of walked.problems) out.push(finding(/permanent error|not valid/.test(p) ? "error" : "warning", "spf_term", p, "", fix));
  if (records[0].length > 450) out.push(finding("warning", "spf_long", `SPF record is ${records[0].length} characters`, "Long records can exceed DNS response limits.", fix));
  if (!out.some((f) => f.level !== "notice")) out.push(finding("ok", "spf_ok", `SPF is valid (${walked.lookups}/10 lookups)`));
  return out;
}

// ---------- DMARC ----------

export function parseTags(record) {
  const tags = {};
  for (const part of record.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  return tags;
}

function checkDmarc(records, inheritedFrom, sendsMail = true) {
  const fix = link("/tools/dmarc-record-generator");
  if (records.length === 0) {
    return [finding("error", "dmarc_missing", "No DMARC record", "Anyone can send mail as this domain, and Gmail/Yahoo/Microsoft require DMARC from bulk senders.", fix)];
  }
  if (records.length > 1) return [finding("error", "dmarc_multiple", `${records.length} DMARC records`, "Receivers ignore DMARC when there is more than one record.", fix)];
  const t = parseTags(records[0]);
  const out = [];
  const where = inheritedFrom ? ` (inherited from ${inheritedFrom})` : "";
  const p = (inheritedFrom ? t.sp || t.p : t.p || "").toLowerCase();
  if (!["none", "quarantine", "reject"].includes(p)) {
    return [finding("error", "dmarc_invalid", "DMARC record has no valid policy (p=)", records[0], fix)];
  }
  if (p === "none") out.push(finding("warning", "dmarc_none", `DMARC policy is p=none${where}`, "Monitoring only: spoofed mail is still delivered. Move to quarantine, then reject, once reports look clean.", link("/products/dmarc-monitoring")));
  if (t.pct && Number(t.pct) < 100 && p !== "none") out.push(finding("warning", "dmarc_pct", `DMARC applies to ${t.pct}% of mail`, "The rest gets no protection. Raise pct to 100.", fix));
  if (!t.rua) out.push(finding(sendsMail ? "warning" : "notice", "dmarc_no_rua", "DMARC has no report address (rua)", "Without reports you can't see who sends mail as your domain.", link("/products/dmarc-monitoring")));
  if (!inheritedFrom && t.sp === "none" && p !== "none") out.push(finding("notice", "dmarc_sp_none", "Subdomains are not protected (sp=none)", "", fix));
  if (!out.some((f) => f.level === "error" || f.level === "warning")) out.push(finding("ok", "dmarc_ok", `DMARC p=${p}${where}`));
  return out;
}

// ---------- DKIM ----------

// Approximate RSA key size from the base64 public key (SubjectPublicKeyInfo length).
export function keyBits(p) {
  const bytes = Buffer.from(p.replace(/\s+/g, ""), "base64").length;
  if (bytes === 0) return 0;
  if (bytes < 100) return 512;
  if (bytes < 200) return 1024;
  if (bytes < 330) return 2048;
  return 4096;
}

async function checkDkim(r, domain, selectors, explicit, sendsMail) {
  const out = [];
  const fix = link("/dkim-setup");
  const read = async (sel) => {
    const res = await q(r.txt, `${sel}._domainkey.${domain}`);
    if (!res.ok) return null;
    const rec = res.value.find((v) => /(^|;)\s*p=/i.test(v) || /v=DKIM1/i.test(v));
    return rec ? { selector: sel, tags: parseTags(rec) } : null;
  };
  // A wildcard *._domainkey answers every selector; then only the user's own selectors mean anything.
  const wildcard = await read(`mv-probe-${Math.random().toString(36).slice(2, 10)}`);
  if (wildcard && !explicit) {
    if (!wildcard.tags.p) return { findings: [finding(sendsMail ? "warning" : "notice", "dkim_wildcard_revoked", "All DKIM selectors are revoked (wildcard record with empty p=)", sendsMail ? "Nothing sent from this domain can pass DKIM." : "Fine for a domain that sends no mail.", fix)], keys: [] };
    return { findings: [finding("notice", "dkim_wildcard", "A wildcard DKIM record answers every selector", "List your real selectors in dkim-selectors to check them.", fix)], keys: [] };
  }
  const found = (await Promise.all(selectors.map(read))).filter(Boolean);
  found.sort((a, b) => a.selector.localeCompare(b.selector));
  const weak = [], k1024 = [], testing = [], revoked = [];
  for (const k of found) {
    const p = k.tags.p ?? "";
    if (!p) { revoked.push(k.selector); continue; }
    k.bits = (k.tags.k || "rsa").toLowerCase() === "rsa" ? keyBits(p) : 256;
    if (k.bits && k.bits < 1024) weak.push(k.selector);
    else if (k.bits === 1024) k1024.push(k.selector);
    if (/\by\b/i.test(k.tags.t || "")) testing.push(k.selector);
  }
  const names = (a) => a.map((x) => `"${x}"`).join(", ");
  if (weak.length) out.push(finding("error", "dkim_weak", `DKIM key${weak.length > 1 ? "s" : ""} under 1024 bits: ${names(weak)}`, "Receivers reject these. Generate 2048-bit keys.", fix));
  if (k1024.length) out.push(finding("warning", "dkim_1024", `1024-bit DKIM key${k1024.length > 1 ? "s" : ""}: ${names(k1024)}`, "2048 bits is the current recommendation; rotate when your provider allows.", fix));
  if (testing.length) out.push(finding("warning", "dkim_testing", `DKIM in test mode (t=y): ${names(testing)}`, "Receivers may ignore signatures in test mode.", fix));
  if (revoked.length) out.push(finding("notice", "dkim_revoked", `Revoked DKIM selector${revoked.length > 1 ? "s" : ""}: ${names(revoked)}`));
  const live = found.filter((k) => k.tags.p);
  if (live.length === 0) {
    if (!sendsMail) out.push(finding("notice", "dkim_none_parked", "No DKIM key (fine: this domain sends no mail)"));
    else out.push(explicit
      ? finding("error", "dkim_missing", `No DKIM key at ${selectors.map((s) => s + "._domainkey").join(", ")}`, "Mail from this domain isn't signed, so DMARC can only pass through SPF.", fix)
      : finding("warning", "dkim_not_found", "No DKIM key found on common selectors", "If you sign with another selector, list it in the dkim-selectors input.", fix));
  } else if (!out.some((f) => f.level === "error" || f.level === "warning")) {
    out.push(finding("ok", "dkim_ok", `DKIM key found: ${live.map((k) => k.selector + (k.bits ? ` (${k.bits} bit)` : "")).join(", ")}`));
  }
  return { findings: out, keys: found.map((k) => ({ selector: k.selector, bits: k.bits || null })) };
}

// ---------- Blocklists ----------

const reverseIp = (ip) => ip.split(".").reverse().join(".");

// A list counts as checked only if its own test entry answers; otherwise our resolver is blocked or the list is down.
async function listWorks(r, zone, probe) {
  const res = await q(r.a, `${probe}.${zone}`);
  return res.ok && res.value.length > 0 && !res.value.some((v) => REFUSED.test(v));
}

export async function expandIps(r, spfIps, hosts, mxHosts) {
  const ips = new Set();
  for (const v of spfIps) {
    const m = /^(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?$/.exec(v);
    if (!m) continue;
    const prefix = m[2] ? Number(m[2]) : 32;
    if (prefix < 30) continue; // a range: we only check single servers
    const base = m[1].split(".").map(Number);
    const n = 2 ** (32 - prefix);
    for (let i = 0; i < n; i++) ips.add([base[0], base[1], base[2], (base[3] & (256 - n)) + i].join("."));
  }
  const names = [...hosts.filter((h) => h.kind === "a").map((h) => h.host)];
  if (hosts.some((h) => h.kind === "mx")) names.push(...mxHosts.filter((h) => !BIG_MX.test(h)));
  for (const name of names) {
    const res = await q(r.a, name);
    if (res.ok) res.value.forEach((ip) => ips.add(ip));
  }
  return [...ips].filter((ip) => !/^(10|127|0)\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(ip)).slice(0, 10);
}

async function checkBlocklists(r, domain, ips) {
  const out = [];
  const unchecked = [];
  const listed = [];
  const fix = link("/tools/blacklist-checker", `&q=${encodeURIComponent(domain)}`);
  for (const l of DOMAIN_LISTS) {
    if (!(await listWorks(r, l.zone, l.test))) { unchecked.push(l.name); continue; }
    const res = await q(r.a, `${domain}.${l.zone}`);
    if (res.ok && res.value.some((v) => !REFUSED.test(v))) {
      listed.push(l.name);
      out.push(finding("error", "domain_listed", `${domain} is listed on ${l.name}`, "Mail and links with this domain get filtered.", fix));
    }
  }
  for (const l of IP_LISTS) {
    if (ips.length === 0) break;
    if (!(await listWorks(r, l.zone, "2.0.0.127"))) { unchecked.push(l.name); continue; }
    for (const ip of ips) {
      const res = await q(r.a, `${reverseIp(ip)}.${l.zone}`);
      if (!res.ok || res.value.length === 0 || res.value.some((v) => REFUSED.test(v))) continue;
      if (l.info && res.value.every((v) => l.info.includes(v))) {
        out.push(finding("notice", "ip_pbl", `${ip} is in the Spamhaus PBL`, "A policy list of dynamic ranges, not a penalty; it only matters if this IP sends mail directly."));
        continue;
      }
      listed.push(l.name);
      out.push(finding("error", "ip_listed", `Sending IP ${ip} is listed on ${l.name}`, "Mail from this server is likely to be blocked or sent to spam.", link("/tools/blacklist-checker", `&q=${ip}`)));
    }
  }
  if (unchecked.length) out.push(finding("notice", "list_unchecked", `Not checked: ${unchecked.join(", ")}`, "These lists don't answer queries from this network (common on cloud runners). Set dns-server to a resolver of your own, or use the link to check them.", fix));
  const checked = [...DOMAIN_LISTS, ...(ips.length ? IP_LISTS : [])].map((l) => l.name).filter((n) => !unchecked.includes(n));
  if (listed.length === 0 && checked.length) out.push(finding("ok", "lists_ok", `Not listed on ${checked.join(", ")} (domain${ips.length ? ` + ${ips.length} sending IP${ips.length === 1 ? "" : "s"}` : ""})`));
  return out;
}

// ---------- Domain ----------

export async function checkDomain(r, domain, opts = {}) {
  const selectors = opts.selectors?.length ? opts.selectors : DEFAULT_SELECTORS;
  const res = { domain, findings: [], facts: {} };
  const add = (section, list) => list.forEach((f) => res.findings.push({ section, ...f }));

  const [mxR, txtR, dmarcR, stsR, tlsR, bimiR] = await Promise.all([
    q(r.mx, domain), q(r.txt, domain), q(r.txt, `_dmarc.${domain}`),
    q(r.txt, `_mta-sts.${domain}`), q(r.txt, `_smtp._tls.${domain}`), q(r.txt, `default._bimi.${domain}`),
  ]);
  if (mxR.nx && txtR.nx) {
    add("DNS", [finding("error", "domain_missing", "The domain does not exist in DNS", "Check the spelling, or whether the domain has expired.")]);
    res.counts = { errors: 1, warnings: 0 };
    return res;
  }
  if (!mxR.ok && !txtR.ok) {
    add("DNS", [finding("error", "dns_error", `DNS lookup failed (${mxR.error})`, "The domain didn't answer; check that it exists and its name servers work.")]);
    res.counts = { errors: 1, warnings: 0 };
    return res;
  }

  // MX
  const mxAll = (mxR.value || []).sort((a, b) => a.priority - b.priority).map((m) => m.exchange.toLowerCase());
  const nullMx = mxAll.length === 1 && (mxAll[0] === "" || mxAll[0] === ".");
  const mx = nullMx ? [] : mxAll;
  res.facts.mx = mx;
  if (nullMx) add("MX", [finding("notice", "mx_null", "Null MX: this domain says it receives no mail")]);
  else if (mx.length === 0) add("MX", [finding("warning", "mx_missing", "No MX record", "The domain can't receive replies or bounces.", link("/tools/mx-lookup", `&domain=${domain}`))]);
  else add("MX", [finding("ok", "mx_ok", `${mx.length} mail server${mx.length > 1 ? "s" : ""}: ${mx.slice(0, 3).join(", ")}${mx.length > 3 ? "…" : ""}`)]);

  // SPF
  const spfRecords = (txtR.value || []).filter((v) => /^v=spf1(\s|$)/i.test(v));
  res.facts.spf = spfRecords[0] || null;
  let walked = { lookups: 0, voids: 0, services: [], problems: [], ips: [], hosts: [] };
  if (spfRecords.length) walked = await walkSpf(r, domain, spfRecords[0]);
  res.facts.spf_lookups = walked.lookups;
  res.facts.services = walked.services.map((s) => ({ name: s.name, include: s.include, spf_url: s.spf_url, dkim_url: s.dkim_url || null }));
  add("SPF", checkSpf(spfRecords, walked));

  // DMARC (a subdomain without its own record inherits the parent's)
  let dmarc = (dmarcR.value || []).filter((v) => /^v=DMARC1/i.test(v));
  let inherited = null;
  if (dmarc.length === 0 && domain.split(".").length > 2) {
    const parent = domain.split(".").slice(1).join(".");
    if (parent.split(".").length >= 2) {
      const pr = await q(r.txt, `_dmarc.${parent}`);
      const pd = (pr.value || []).filter((v) => /^v=DMARC1/i.test(v));
      if (pd.length) { dmarc = pd; inherited = parent; }
    }
  }
  res.facts.dmarc = dmarc[0] || null;
  add("DMARC", checkDmarc(dmarc, inherited, !(spfRecords.length === 1 && /^v=spf1\s+-all\s*$/i.test(spfRecords[0]))));

  // DKIM ("v=spf1 -all" = the domain declares it sends no mail)
  const sendsMail = !(spfRecords.length === 1 && /^v=spf1\s+-all\s*$/i.test(spfRecords[0]));
  res.facts.sends_mail = sendsMail;
  const dk = await checkDkim(r, domain, selectors, Boolean(opts.selectors?.length), sendsMail);
  res.facts.dkim = dk.keys;
  add("DKIM", dk.findings);

  // Extras: optional standards, reported as notices only
  const has = (rr, re) => (rr.value || []).some((v) => re.test(v));
  res.facts.mta_sts = has(stsR, /^v=STSv1/i);
  res.facts.tls_rpt = has(tlsR, /^v=TLSRPTv1/i);
  res.facts.bimi = has(bimiR, /^v=BIMI1/i);
  const extras = [];
  if (!res.facts.mta_sts && mx.length) extras.push(finding("notice", "no_mta_sts", "No MTA-STS", "Incoming mail can be downgraded to unencrypted connections.", link("/toolbox", `&q=${domain}`)));
  if (!res.facts.tls_rpt && mx.length) extras.push(finding("notice", "no_tls_rpt", "No TLS-RPT", "You won't hear about TLS delivery failures.", link("/toolbox", `&q=${domain}`)));
  if (mx.length && res.facts.mta_sts && res.facts.tls_rpt) extras.push(finding("ok", "extras_ok", "MTA-STS and TLS-RPT are set up"));
  if (extras.length) add("Extras", extras);

  // Blocklists
  if (opts.blocklists !== false) {
    const ips = await expandIps(r, walked.ips, walked.hosts, mx);
    res.facts.sending_ips = ips;
    add("Blocklists", await checkBlocklists(r, domain, ips));
  }
  res.counts = {
    errors: res.findings.filter((f) => f.level === "error").length,
    warnings: res.findings.filter((f) => f.level === "warning").length,
  };
  return res;
}
