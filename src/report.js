// Turns check results into the job summary (Markdown), workflow annotations and the issue body.
import { link } from "./checks.js";

const ICON = { error: "❌", warning: "⚠️", notice: "ℹ️", ok: "✅" };
const ORDER = { error: 0, warning: 1, notice: 2, ok: 3 };
const esc = (s) => String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

export function domainTable(res) {
  const rows = [...res.findings].sort((a, b) => ORDER[a.level] - ORDER[b.level]);
  const lines = ["| | Check | Result | How to fix |", "|---|---|---|---|"];
  for (const f of rows) {
    const text = f.detail ? `**${esc(f.title)}**<br>${esc(f.detail)}` : esc(f.title);
    lines.push(`| ${ICON[f.level]} | ${f.section} | ${text} | ${f.fix ? `[Guide](${f.fix})` : ""} |`);
  }
  return lines.join("\n");
}

function servicesLine(res) {
  const s = res.facts.services || [];
  if (!s.length) return "";
  return `\nServices found in SPF: ${s.map((x) => `[${x.name}](${x.spf_url})`).join(", ")}\n`;
}

export function summaryMarkdown(results) {
  const errors = results.reduce((n, r) => n + (r.counts?.errors || 0), 0);
  const warnings = results.reduce((n, r) => n + (r.counts?.warnings || 0), 0);
  const head = errors ? `❌ ${errors} error${errors > 1 ? "s" : ""}` : warnings ? `⚠️ No errors` : "✅ All checks passed";
  const parts = [`## Email DNS check\n\n${head}${warnings ? `, ${warnings} warning${warnings > 1 ? "s" : ""}` : ""} across ${results.length} domain${results.length > 1 ? "s" : ""}.\n`];
  for (const r of results) {
    const c = r.counts || { errors: 0, warnings: 0 };
    const mark = c.errors ? "❌" : c.warnings ? "⚠️" : "✅";
    parts.push(`### ${mark} ${r.domain}\n\n${domainTable(r)}\n${servicesLine(r)}\n[Full report and grade for ${r.domain}](${link("/tools/email-domain-grader", `&domain=${encodeURIComponent(r.domain)}`)})\n`);
  }
  parts.push(`<sub>Checked by [Email DNS Check](https://github.com/mailvetted/email-dns-check) from [Mailvetted](${link("/")}). DNS only: nothing is sent anywhere.</sub>`);
  return parts.join("\n");
}

// GitHub workflow commands; properties and message must be escaped.
const escData = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
export function annotations(results) {
  const out = [];
  for (const r of results) {
    for (const f of r.findings) {
      if (f.level !== "error" && f.level !== "warning") continue;
      const msg = [f.detail, f.fix && `Fix: ${f.fix}`].filter(Boolean).join(" ");
      out.push(`::${f.level} title=${escProp(`${r.domain}: ${f.title}`)}::${escData(msg || f.title)}`);
    }
  }
  return out;
}

// A stable fingerprint of the problems, so the issue is only updated when something actually changed.
export function fingerprint(results) {
  return results.flatMap((r) => r.findings.filter((f) => f.level === "error" || f.level === "warning")
    .map((f) => `${r.domain}|${f.id}|${f.title}`)).sort().join("\n");
}

export function issueBody(results, runUrl, fp) {
  return `${summaryMarkdown(results)}\n\n---\nThis issue is updated by the scheduled check${runUrl ? ` ([latest run](${runUrl}))` : ""} and closes itself when everything passes.\n\n<!-- email-dns-check:${Buffer.from(fp).toString("base64")} -->\n`;
}
