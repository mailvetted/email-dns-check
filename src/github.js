// Opens, updates or closes one issue that tracks the problems. Uses the workflow's GITHUB_TOKEN (needs issues: write).
const LABEL = "email-dns-check";
const TITLE = "Email DNS check: problems found";

async function api(token, method, path, body) {
  const res = await fetch(`${process.env.GITHUB_API_URL || "https://api.github.com"}${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "User-Agent": "email-dns-check",
      "X-GitHub-Api-Version": "2022-11-28", ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`GitHub API ${method} ${path}: ${res.status} ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : {};
}

export async function syncIssue({ token, repo, hasProblems, body, fp, runUrl, fetchImpl }) {
  if (fetchImpl) globalThis.fetch = fetchImpl;
  const open = await api(token, "GET", `/repos/${repo}/issues?state=open&labels=${LABEL}&per_page=10`);
  const existing = open.find((i) => !i.pull_request);
  const marker = `email-dns-check:${Buffer.from(fp).toString("base64")}`;
  if (hasProblems) {
    if (!existing) {
      try { await api(token, "POST", `/repos/${repo}/labels`, { name: LABEL, color: "d93f0b", description: "Email DNS (SPF, DKIM, DMARC) problems" }); } catch { /* exists */ }
      const issue = await api(token, "POST", `/repos/${repo}/issues`, { title: TITLE, body, labels: [LABEL] });
      return { action: "opened", number: issue.number };
    }
    if ((existing.body || "").includes(marker)) return { action: "unchanged", number: existing.number };
    await api(token, "PATCH", `/repos/${repo}/issues/${existing.number}`, { body });
    await api(token, "POST", `/repos/${repo}/issues/${existing.number}/comments`, { body: `The problems changed. ${runUrl ? `[Latest run](${runUrl})` : ""}` });
    return { action: "updated", number: existing.number };
  }
  if (existing) {
    await api(token, "POST", `/repos/${repo}/issues/${existing.number}/comments`, { body: `✅ All checks pass now, closing. ${runUrl ? `[Run](${runUrl})` : ""}` });
    await api(token, "PATCH", `/repos/${repo}/issues/${existing.number}`, { state: "closed", state_reason: "completed" });
    return { action: "closed", number: existing.number };
  }
  return { action: "none" };
}
