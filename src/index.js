// Entry point of the action. Reads inputs from the environment the runner provides, no toolkit needed.
import { appendFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { checkDomain, makeResolver, normalizeDomain } from "./checks.js";
import { annotations, fingerprint, issueBody, summaryMarkdown } from "./report.js";
import { syncIssue } from "./github.js";

const input = (name, def = "") => {
  const v = process.env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`];
  return v === undefined || v === "" ? def : v.trim();
};
const list = (s) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
const setOutput = (name, value) => {
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${name}<<__EDC__\n${value}\n__EDC__\n`);
};

async function main() {
  const raw = list(input("domains"));
  const domains = [...new Set(raw.map(normalizeDomain).filter(Boolean))];
  const bad = raw.filter((d) => !normalizeDomain(d));
  if (bad.length) console.log(`::warning::Skipping invalid domain(s): ${bad.join(", ")}`);
  if (domains.length === 0) throw new Error("Set the domains input, e.g. domains: example.com");
  if (domains.length > 50) throw new Error("At most 50 domains per run.");

  const failOn = input("fail-on", "error").toLowerCase();
  const r = makeResolver(input("dns-server"));
  const opts = { selectors: list(input("dkim-selectors")), blocklists: input("blocklists", "true") !== "false" };

  const results = [];
  for (const d of domains) {
    console.log(`::group::${d}`);
    const res = await checkDomain(r, d, opts);
    for (const f of res.findings) console.log(`${f.level.padEnd(7)} ${f.section.padEnd(10)} ${f.title}`);
    console.log("::endgroup::");
    results.push(res);
  }

  annotations(results).forEach((a) => console.log(a));
  const md = summaryMarkdown(results);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + "\n");
  const errors = results.reduce((n, x) => n + (x.counts?.errors || 0), 0);
  const warnings = results.reduce((n, x) => n + (x.counts?.warnings || 0), 0);
  const reportPath = `${process.env.RUNNER_TEMP || tmpdir()}/email-dns-check.json`;
  writeFileSync(reportPath, JSON.stringify(results, null, 2));
  setOutput("errors", String(errors));
  setOutput("warnings", String(warnings));
  setOutput("report", reportPath);

  const failing = failOn === "warning" ? errors + warnings : failOn === "never" ? 0 : errors;
  if (input("create-issue", "false") === "true") {
    const token = input("github-token") || process.env.GITHUB_TOKEN;
    const repo = process.env.GITHUB_REPOSITORY;
    if (!token || !repo) console.log("::warning::create-issue needs github-token and a repository.");
    else {
      const runUrl = process.env.GITHUB_RUN_ID ? `${process.env.GITHUB_SERVER_URL}/${repo}/actions/runs/${process.env.GITHUB_RUN_ID}` : "";
      const issueOn = input("issue-on", failOn === "never" ? "error" : failOn);
      const problems = issueOn === "warning" ? errors + warnings : errors;
      const fp = fingerprint(results);
      try {
        const out = await syncIssue({ token, repo, hasProblems: problems > 0, body: issueBody(results, runUrl, fp), fp, runUrl });
        if (out.number) console.log(`Issue #${out.number}: ${out.action}`);
        setOutput("issue", out.number ? String(out.number) : "");
      } catch (e) {
        console.log(`::warning::Could not update the issue (add "permissions: issues: write" to the workflow): ${e.message}`);
      }
    }
  }
  console.log(`\n${errors} error(s), ${warnings} warning(s).`);
  if (failing > 0) process.exitCode = 1;
}

main().catch((e) => { console.log(`::error::${e.message}`); process.exitCode = 1; });
