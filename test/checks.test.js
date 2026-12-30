import { test } from "node:test";
import assert from "node:assert/strict";
import { checkDomain, keyBits, normalizeDomain, parseSpf, walkSpf, expandIps } from "../src/checks.js";
import { annotations, fingerprint, summaryMarkdown, issueBody } from "../src/report.js";
import { syncIssue } from "../src/github.js";

// Fake DNS: zone maps "name|type" to answers; missing names are NXDOMAIN.
function fakeDns(zone) {
  const look = (type) => async (name) => {
    const key = `${name.toLowerCase()}|${type}`;
    if (key in zone) {
      const v = zone[key];
      if (v instanceof Error) throw v;
      return v;
    }
    const known = Object.keys(zone).some((k) => k.startsWith(`${name.toLowerCase()}|`));
    throw Object.assign(new Error("nodata"), { code: known ? "ENODATA" : "ENOTFOUND" });
  };
  return { txt: look("txt"), mx: look("mx"), a: look("a") };
}
const KEY2048 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + "A".repeat(348);
const KEY1024 = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ" + "A".repeat(178);
const base = (extra = {}) => ({
  "ex.com|mx": [{ exchange: "mx.ex.com", priority: 10 }],
  "ex.com|txt": ["v=spf1 include:_spf.google.com ip4:203.0.113.5 ~all", "google-site-verification=x"],
  "_spf.google.com|txt": ["v=spf1 include:_netblocks.google.com ~all"],
  "_netblocks.google.com|txt": ["v=spf1 ip4:35.190.247.0/24 ~all"],
  "_dmarc.ex.com|txt": ["v=DMARC1; p=reject; rua=mailto:d@ex.com"],
  "google._domainkey.ex.com|txt": [`v=DKIM1; k=rsa; p=${KEY2048}`],
  "_mta-sts.ex.com|txt": ["v=STSv1; id=1"],
  "_smtp._tls.ex.com|txt": ["v=TLSRPTv1; rua=mailto:t@ex.com"],
  ...extra,
});
const ids = (res, level) => res.findings.filter((f) => !level || f.level === level).map((f) => f.id);

test("healthy domain has no errors or warnings and names the service", async () => {
  const res = await checkDomain(fakeDns(base()), "ex.com", { blocklists: false });
  assert.deepEqual(res.counts, { errors: 0, warnings: 0 });
  assert.equal(res.facts.spf_lookups, 2);
  assert.equal(res.facts.services[0].name, "Google Workspace");
  assert.match(res.facts.services[0].spf_url, /spf-records\/google-workspace/);
  assert.ok(ids(res, "ok").includes("dkim_ok"));
});

test("missing SPF and DMARC are errors", async () => {
  const z = base({ "ex.com|txt": ["hello"] });
  delete z["_dmarc.ex.com|txt"];
  const res = await checkDomain(fakeDns(z), "ex.com", { blocklists: false });
  assert.ok(ids(res, "error").includes("spf_missing"));
  assert.ok(ids(res, "error").includes("dmarc_missing"));
});

test("SPF over 10 lookups, +all and multiple records", async () => {
  const z = base({ "ex.com|txt": ["v=spf1 " + Array.from({ length: 11 }, (_, i) => `include:s${i}.ex.net`).join(" ") + " +all", "v=spf1 -all"] });
  for (let i = 0; i < 11; i++) z[`s${i}.ex.net|txt`] = ["v=spf1 ip4:198.51.100.1 -all"];
  const res = await checkDomain(fakeDns(z), "ex.com", { blocklists: false });
  const e = ids(res, "error");
  assert.ok(e.includes("spf_too_many_lookups") && e.includes("spf_pass_all") && e.includes("spf_multiple"));
});

test("include without SPF is a permanent error; ptr is flagged", async () => {
  const z = base({ "ex.com|txt": ["v=spf1 include:gone.ex.net ptr -all"], "gone.ex.net|txt": ["not spf"] });
  const res = await checkDomain(fakeDns(z), "ex.com", { blocklists: false });
  assert.ok(res.findings.some((f) => f.level === "error" && /gone\.ex\.net has no SPF/.test(f.title)));
  assert.ok(res.findings.some((f) => /ptr/.test(f.title)));
});

test("redirect is followed and counted", async () => {
  const st = await walkSpf(fakeDns({ "spf.ex.net|txt": ["v=spf1 include:_spf.google.com ~all"], ..._g() }), "ex.com", "v=spf1 redirect=spf.ex.net");
  assert.equal(st.lookups, 2);
});
function _g() { return { "_spf.google.com|txt": ["v=spf1 ip4:1.2.3.0/24 ~all"] }; }

test("DMARC p=none, pct and no rua are warnings; subdomain inherits parent", async () => {
  const z = base({ "_dmarc.ex.com|txt": ["v=DMARC1; p=quarantine; pct=50"] });
  const res = await checkDomain(fakeDns(z), "ex.com", { blocklists: false });
  assert.ok(ids(res, "warning").includes("dmarc_pct") && ids(res, "warning").includes("dmarc_no_rua"));
  const sub = { ...base(), "mail.ex.com|txt": ["v=spf1 -all"], "mail.ex.com|mx": [{ exchange: "mx.ex.com", priority: 1 }] };
  sub["_dmarc.ex.com|txt"] = ["v=DMARC1; p=reject; sp=none; rua=mailto:a@ex.com"];
  const r2 = await checkDomain(fakeDns(sub), "mail.ex.com", { blocklists: false });
  assert.ok(r2.findings.some((f) => f.id === "dmarc_none" && /inherited from ex\.com/.test(f.title)));
});

test("DKIM key size, test mode, explicit selector missing, wildcard", async () => {
  assert.equal(keyBits(KEY2048), 2048);
  assert.equal(keyBits(KEY1024), 1024);
  const z = base({ "google._domainkey.ex.com|txt": [`v=DKIM1; t=y; p=${KEY1024}`] });
  const res = await checkDomain(fakeDns(z), "ex.com", { blocklists: false });
  assert.ok(ids(res, "warning").includes("dkim_1024") && ids(res, "warning").includes("dkim_testing"));
  const r2 = await checkDomain(fakeDns(base()), "ex.com", { blocklists: false, selectors: ["s1"] });
  assert.ok(ids(r2, "error").includes("dkim_missing"));
  const wild = fakeDns(base());
  const txt = wild.txt;
  wild.txt = async (n) => (/\._domainkey\./.test(n) ? ["v=DKIM1; p="] : txt(n));
  const r3 = await checkDomain(wild, "ex.com", { blocklists: false });
  assert.deepEqual(ids(r3).filter((i) => i.startsWith("dkim")), ["dkim_wildcard_revoked"]);
});

test("parked domain (null MX, -all) gets no DKIM or rua warnings", async () => {
  const z = { "parked.com|mx": [{ exchange: "", priority: 0 }], "parked.com|txt": ["v=spf1 -all"], "_dmarc.parked.com|txt": ["v=DMARC1; p=reject"] };
  const res = await checkDomain(fakeDns(z), "parked.com", { blocklists: false });
  assert.deepEqual(res.counts, { errors: 0, warnings: 0 });
});

test("domain that does not exist", async () => {
  const res = await checkDomain(fakeDns({}), "nope.example", { blocklists: false });
  assert.deepEqual(ids(res), ["domain_missing"]);
});

test("blocklists: listed IP, PBL is a notice, refused lists are reported as unchecked", async () => {
  const z = base({
    "dbltest.com.dbl.spamhaus.org|a": ["127.255.255.254"], // public resolver refused
    "test.surbl.org.multi.surbl.org|a": ["127.0.0.8"],
    "2.0.0.127.zen.spamhaus.org|a": ["127.0.0.2"],
    "5.113.0.203.zen.spamhaus.org|a": ["127.0.0.11"],
    "2.0.0.127.bl.spamcop.net|a": ["127.0.0.2"],
    "5.113.0.203.bl.spamcop.net|a": ["127.0.0.2"],
  });
  const res = await checkDomain(fakeDns(z), "ex.com", {});
  assert.deepEqual(res.facts.sending_ips, ["203.0.113.5"]);
  assert.ok(res.findings.some((f) => f.id === "ip_listed" && /SpamCop/.test(f.title)));
  assert.ok(ids(res, "notice").includes("ip_pbl"));
  const un = res.findings.find((f) => f.id === "list_unchecked");
  assert.match(un.title, /Spamhaus DBL/);
  assert.match(un.title, /Barracuda/);
});

test("expandIps keeps /30 and smaller, skips private and big providers", async () => {
  const r = fakeDns({ "mx.ex.com|a": ["10.0.0.1", "198.51.100.7"], "out.ex.com|a": ["198.51.100.9"] });
  const ips = await expandIps(r, ["203.0.113.4/30", "192.0.2.0/24"], [{ kind: "a", host: "out.ex.com" }, { kind: "mx", host: "ex.com" }], ["mx.ex.com", "aspmx.l.google.com"]);
  assert.deepEqual(ips, ["203.0.113.4", "203.0.113.5", "203.0.113.6", "203.0.113.7", "198.51.100.9", "198.51.100.7"]);
});

test("normalizeDomain and SPF parsing", () => {
  assert.equal(normalizeDomain("https://Example.COM/path"), "example.com");
  assert.equal(normalizeDomain("jane@ex.co.uk"), "ex.co.uk");
  assert.equal(normalizeDomain("not a domain"), null);
  assert.equal(parseSpf("v=spf1 -all")[0].qual, "-");
});

test("report: summary, escaped annotations, stable fingerprint", async () => {
  const z = base({ "ex.com|txt": ["v=spf1 +all"] });
  const res = await checkDomain(fakeDns(z), "ex.com", { blocklists: false });
  const md = summaryMarkdown([res]);
  assert.match(md, /### ❌ ex\.com/);
  assert.match(md, /email-domain-grader\?utm_source=github-action&utm_medium=integration&domain=ex\.com/);
  const a = annotations([res]);
  assert.ok(a.every((l) => /^::(error|warning) title=[^:]*::/.test(l)));
  assert.equal(fingerprint([res]), fingerprint([res]));
  assert.match(issueBody([res], "", fingerprint([res])), /<!-- email-dns-check:/);
});

test("issue: opens, stays, updates, closes", async () => {
  const calls = [];
  let issues = [];
  const fetchImpl = async (url, init) => {
    const path = new URL(url).pathname;
    calls.push(`${init.method} ${path}`);
    const body = init.body ? JSON.parse(init.body) : null;
    let out = {};
    if (init.method === "GET") out = issues;
    else if (path.endsWith("/issues") && init.method === "POST") { issues = [{ number: 7, body: body.body }]; out = issues[0]; }
    else if (/issues\/7$/.test(path) && body.body) issues[0].body = body.body;
    else if (/issues\/7$/.test(path) && body.state === "closed") issues = [];
    return new Response(JSON.stringify(out), { status: 200 });
  };
  const args = (hasProblems, fp) => ({ token: "t", repo: "o/r", hasProblems, body: `x <!-- email-dns-check:${Buffer.from(fp).toString("base64")} -->`, fp, runUrl: "", fetchImpl });
  assert.equal((await syncIssue(args(true, "a"))).action, "opened");
  assert.equal((await syncIssue(args(true, "a"))).action, "unchanged");
  assert.equal((await syncIssue(args(true, "b"))).action, "updated");
  assert.equal((await syncIssue(args(false, ""))).action, "closed");
  assert.equal((await syncIssue(args(false, ""))).action, "none");
});
