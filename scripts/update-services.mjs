// Refreshes data/services.json from Mailvetted's open data (CC BY 4.0): which SPF include belongs to which
// email service, and the DKIM selectors those services publish. Run: node scripts/update-services.mjs
import { writeFile } from "node:fs/promises";

const base = "https://mailvetted.com/open-data";
const get = async (name) => {
  const res = await fetch(`${base}/${name}`);
  if (!res.ok) throw new Error(`${name}: HTTP ${res.status}`);
  return res.json();
};
const spf = await get("spf-services.json");
const dkim = await get("dkim-services.json");

const services = {};
for (const s of spf.services) {
  for (const inc of [s.spf_include, ...(s.regional_variants || [])]) {
    const m = /^include:(.+)$/i.exec(String(inc || "").trim());
    if (m) services[m[1].toLowerCase()] = { name: s.service, spf_url: s.url };
  }
}
const selectors = new Set();
const dkimPages = {};
for (const d of dkim) {
  dkimPages[d.service] = d.url;
  for (const r of d.records || []) {
    const m = /^([a-z0-9-]+)\._domainkey$/i.exec(r.name || "");
    if (m) selectors.add(m[1].toLowerCase());
  }
  for (const s of d.selectors || []) if (/^[a-z0-9-]+$/i.test(s)) selectors.add(s.toLowerCase());
}
for (const v of Object.values(services)) if (dkimPages[v.name]) v.dkim_url = dkimPages[v.name];
if (Object.keys(services).length < 40 || selectors.size < 5) throw new Error("open data looks incomplete; keeping the old file");

const out = { source: "https://mailvetted.com/open-data (CC BY 4.0)", updated: spf.measured_on, spf_includes: services,
  dkim_selectors: [...selectors].sort() };
await writeFile(new URL("../data/services.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log(`services: ${Object.keys(services).length}, selectors: ${selectors.size}`);
