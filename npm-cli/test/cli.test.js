import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test } from "node:test";
import { run, MAX_TEXT_CHARS } from "../src/cli.js";
import { CliError, analyze, resolveApiUrl } from "../src/api.js";
import { EXIT_CODES, renderHuman, sanitizeTerminal } from "../src/output.js";

function response(result, status = 200) {
  return { ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(result) };
}
function result(verdict = "SAFE", riskLevel = "LOW", score = 0) {
  return {
    risk_level: riskLevel, risk_score: score, confidence: 0, verdict,
    summary: "Backend summary.", indicators: score ? [{ type: "urgency_language", severity: "MEDIUM", score: 15, source: "HEURISTIC", explanation: "The message pressures quick action." }] : [],
    analysis: { text_analyzed: true, url_analyzed: false, heuristics_used: true, ml_used: true, llm_used: false },
  };
}
function stream(text) { return Readable.from([text]); }
function output() { let value = ""; return { write(chunk) { value += chunk; }, get value() { return value; } }; }
function fetcher(payload, status = 200, calls = []) {
  return async (url, options) => { calls.push({ url, options }); return response(payload, status); };
}
async function execute(argv, options = {}) {
  const stdout = output(); const stderr = output();
  const code = await run(argv, { stdout, stderr, stdin: stream(options.stdin ?? ""), ...options });
  return { code, stdout: stdout.value, stderr: stderr.value };
}

test("help and version", async () => {
  assert.equal((await execute(["--version"])).stdout, "0.1.0\n");
  assert.match((await execute(["--help"])).stdout, /analyze <input>/);
  assert.match((await execute(["analyze", "--help"])).stdout, /--file <path>/);
});

test("URL input posts URL only and uses production default", async () => {
  const calls = []; const payload = result();
  const runResult = await execute(["analyze", "https://example.com/login"], { fetchImpl: fetcher(payload, 200, calls) });
  assert.equal(runResult.code, EXIT_CODES.SAFE);
  assert.match(calls[0].url, /^https:\/\/kldiu1rxb5\.execute-api\.us-east-1\.amazonaws\.com\/api\/v1\/analyze$/);
  assert.deepEqual(JSON.parse(calls[0].options.body), { url: "https://example.com/login" });
});

test("text, file, and stdin input work", async () => {
  const calls = []; const payload = result();
  let runResult = await execute(["analyze", "message text"], { fetchImpl: fetcher(payload, 200, calls) });
  assert.equal(runResult.code, 0);
  const directory = await mkdtemp(join(tmpdir(), "cybersentinel-npm-"));
  try {
    const path = join(directory, "message.txt"); await writeFile(path, "file text", "utf8");
    runResult = await execute(["analyze", "--file", path], { fetchImpl: fetcher(payload, 200, calls) });
    assert.equal(runResult.code, 0);
    runResult = await execute(["analyze"], { stdin: "piped text", fetchImpl: fetcher(payload, 200, calls) });
    assert.equal(runResult.code, 0);
    assert.deepEqual(JSON.parse(calls[1].options.body), { text: "file text" });
    assert.deepEqual(JSON.parse(calls[2].options.body), { text: "piped text" });
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test("JSON output is canonical and stdout-pure", async () => {
  const payload = result("PHISHING", "HIGH", 60);
  const runResult = await execute(["analyze", "text", "--json"], { fetchImpl: fetcher(payload) });
  assert.equal(runResult.code, EXIT_CODES.PHISHING);
  assert.deepEqual(JSON.parse(runResult.stdout), payload);
  assert.equal(runResult.stderr, "");
});

test("exit codes cover all verdicts", async () => {
  for (const [verdict, riskLevel, expected] of [["SAFE", "LOW", 0], ["SUSPICIOUS", "MEDIUM", 1], ["PHISHING", "HIGH", 2], ["PHISHING", "CRITICAL", 2]]) {
    assert.equal((await execute(["analyze", "text"], { fetchImpl: fetcher(result(verdict, riskLevel, 50)) })).code, expected);
  }
});

test("API URL, timeout, environment, and one request are controlled", async () => {
  const calls = []; const old = process.env.CYBERSENTINEL_API_URL;
  process.env.CYBERSENTINEL_API_URL = "https://env.example";
  try {
    await execute(["analyze", "text", "--api-url", "https://override.example", "--timeout", "12"], { fetchImpl: fetcher(result(), 200, calls) });
  } finally { if (old === undefined) delete process.env.CYBERSENTINEL_API_URL; else process.env.CYBERSENTINEL_API_URL = old; }
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://override.example/api/v1/analyze");
  assert.equal(calls[0].options.signal.aborted, false);
});

test("empty, oversized, invalid file, and invalid UTF-8 fail without API calls", async () => {
  const calls = []; const fetchImpl = fetcher(result(), 200, calls);
  assert.equal((await execute(["analyze"], { fetchImpl })).code, 3);
  assert.equal((await execute(["analyze", "a".repeat(MAX_TEXT_CHARS + 1)], { fetchImpl })).code, 3);
  const directory = await mkdtemp(join(tmpdir(), "cybersentinel-npm-errors-"));
  try {
    const bad = join(directory, "bad.txt"); await writeFile(bad, Buffer.from([0xff, 0xfe]));
    assert.equal((await execute(["analyze", "--file", bad], { fetchImpl })).code, 3);
    assert.equal((await execute(["analyze", "--file", join(directory, "missing")], { fetchImpl })).code, 3);
  } finally { await rm(directory, { recursive: true, force: true }); }
  assert.equal(calls.length, 0);
});

test("HTTP errors, timeout, malformed JSON, and malformed response are safe", async () => {
  for (const status of [400, 401, 403, 404, 413, 429, 500, 502, 503, 504]) {
    const runResult = await execute(["analyze", "text"], { fetchImpl: fetcher({ detail: "safe detail" }, status) });
    assert.equal(runResult.code, 3); assert.equal(runResult.stdout, ""); assert.doesNotMatch(runResult.stderr, /Traceback|secret/);
  }
  const timeout = async () => { const error = new Error("timed out"); error.name = "AbortError"; throw error; };
  assert.match((await execute(["analyze", "text"], { fetchImpl: timeout })).stderr, /timed out/);
  const malformed = async () => ({ ok: true, status: 200, text: async () => "not JSON" });
  assert.match((await execute(["analyze", "text"], { fetchImpl: malformed })).stderr, /Invalid response/);
  assert.equal((await execute(["analyze", "text"], { fetchImpl: fetcher({}) })).code, 3);
});

test("human output includes indicators and layer metadata", () => {
  const stream = output(); renderHuman(result("PHISHING", "HIGH", 60), stream);
  assert.match(stream.value, /Risk       HIGH/); assert.match(stream.value, /Verdict    PHISHING/); assert.match(stream.value, /\[x\] Heuristics/); assert.match(stream.value, /\[x\] ML/); assert.match(stream.value, /\[ \] LLM/);
});

test("terminal controls are escaped and no shell APIs are needed", () => {
  const clean = sanitizeTerminal("safe\x1b[2J\r\n\u202ehidden");
  assert.equal(clean, "safe\\u001b[2J\\u000d\\u000a\\u202ehidden");
});

test("API validation rejects unsafe API destinations and target URLs are never fetched", async () => {
  for (const value of ["", "ftp://api.example", "https://user:pass@api.example", "https://api.example/?x=1"]) assert.throws(() => resolveApiUrl(value), CliError);
  const calls = []; const target = "https://target.example/path";
  await execute(["analyze", target], { fetchImpl: fetcher(result(), 200, calls) });
  assert.equal(calls.length, 1); assert.match(calls[0].url, /kldiu1rxb5\.execute-api/); assert.doesNotMatch(calls[0].url, /target\.example/);
});

test("file content is data, not executable code", async () => {
  const calls = []; const directory = await mkdtemp(join(tmpdir(), "cybersentinel-npm-security-"));
  try {
    const path = join(directory, "$(touch hacked).txt"); await writeFile(path, "<script>alert(1)</script>", "utf8");
    const runResult = await execute(["analyze", "--file", path, "--json"], { fetchImpl: fetcher(result(), 200, calls) });
    assert.equal(runResult.code, 0); assert.deepEqual(JSON.parse(calls[0].options.body), { text: "<script>alert(1)</script>" });
  } finally { await rm(directory, { recursive: true, force: true }); }
});
