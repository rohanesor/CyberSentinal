import { readFile, stat } from "node:fs/promises";
import { analyze, CliError, resolveApiUrl, resolveTimeout } from "./api.js";
import { EXIT_CODES, exitCodeFor, renderHuman, renderJson, sanitizeTerminal } from "./output.js";

export const MAX_TEXT_CHARS = 100_000;

function help() {
  return `CyberSentinel — explainable phishing & social-engineering detection

Usage:
  cybersentinel analyze <input>
  cybersentinel analyze --file <path>

Commands:
  analyze       Analyze a URL, text, UTF-8 file, or stdin

Options:
  --api-url <url>       API base URL (env: CYBERSENTINEL_API_URL)
  --timeout <seconds>   Request timeout (env: CYBERSENTINEL_API_TIMEOUT, default: 30)
  --json                Output only canonical response JSON
  -h, --help            Show help
  -v, --version         Show version

Examples:
  cybersentinel analyze "https://example.com/login"
  cybersentinel analyze "URGENT: verify your password immediately"
  cybersentinel analyze --file suspicious.txt --json
  cat suspicious.txt | cybersentinel analyze

Exit codes: 0 SAFE, 1 SUSPICIOUS/UNKNOWN, 2 PHISHING, 3 ERROR`;
}

const analyzeHelp = `Usage:
  cybersentinel analyze <input>
  cybersentinel analyze --file <path>
  cat file.txt | cybersentinel analyze

Options:
  --file <path>         Read bounded UTF-8 text from a file
  --api-url <url>       API base URL override
  --timeout <seconds>   Request timeout in seconds
  --json                Output only canonical response JSON
  -h, --help            Show this help`;

function parseArgs(argv) {
  const options = { command: null, input: null, file: null, json: false, apiUrl: undefined, timeout: undefined };
  const positionals = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--json") options.json = true;
    else if (arg === "-h" || arg === "--help") options.help = true;
    else if (arg === "-v" || arg === "--version") options.version = true;
    else if (arg === "--file" || arg === "--api-url" || arg === "--timeout") {
      if (!argv[index + 1]) throw new CliError(`${arg} requires a value.`);
      const optionName = { "api-url": "apiUrl", timeout: "timeout", file: "file" }[arg.slice(2)];
      options[optionName] = argv[++index];
    } else if (arg.startsWith("--")) throw new CliError(`Unknown option: ${arg}`);
    else positionals.push(arg);
  }
  options.command = positionals.shift() || null;
  if (positionals.length > 1) throw new CliError("Only one direct input is supported.");
  options.input = positionals[0] || null;
  return options;
}

function validateText(text, message) {
  if (text.length > MAX_TEXT_CHARS) throw new CliError(message);
  if (!text.trim()) throw new CliError("Input contains no meaningful text.");
  return text;
}

async function readInput(options, stdin) {
  if (options.file && options.input) throw new CliError("Use either a direct input or --file, not both.");
  if (options.file) {
    try {
      const details = await stat(options.file);
      if (!details.isFile()) throw new CliError("Input path is not a regular file.");
      if (details.size > MAX_TEXT_CHARS * 4) throw new CliError("Input file exceeds CyberSentinel's maximum text size.");
      const bytes = await readFile(options.file);
      let text;
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      } catch {
        throw new CliError("Unable to read file as UTF-8.");
      }
      return validateText(text, "Input file exceeds CyberSentinel's maximum text size.");
    } catch (error) {
      if (error instanceof CliError) throw error;
      if (error.code === "ENOENT") throw new CliError("Input file does not exist.");
      if (error.code === "EACCES") throw new CliError("Permission denied while reading input file.");
      if (error instanceof TypeError || error.code === "ERR_INVALID_ARG_VALUE") throw new CliError("Unable to read file as UTF-8.");
      throw new CliError("Unable to read input file.");
    }
  }
  if (options.input !== null) return validateText(options.input, "Input exceeds CyberSentinel's maximum text size.");
  const chunks = [];
  let totalBytes = 0;
  for await (const chunk of stdin) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_TEXT_CHARS * 4) throw new CliError("Input exceeds CyberSentinel's maximum text size.");
    chunks.push(bytes);
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
  } catch {
    throw new CliError("Unable to read stdin as UTF-8.");
  }
  return validateText(text, "Input exceeds CyberSentinel's maximum text size.");
}

export async function run(argv, { stdin = process.stdin, stdout = process.stdout, stderr = process.stderr, fetchImpl = globalThis.fetch } = {}) {
  try {
    if (!argv.length || argv.includes("--help") && argv[0] !== "analyze") {
      stdout.write(`${help()}\n`);
      return EXIT_CODES.SAFE;
    }
    if (argv[0] === "--version" || argv[0] === "-v") {
      stdout.write("0.1.0\n");
      return EXIT_CODES.SAFE;
    }
    const options = parseArgs(argv);
    if (options.command !== "analyze") throw new CliError("Use the analyze command.");
    if (options.help) {
      stdout.write(`${analyzeHelp}\n`);
      return EXIT_CODES.SAFE;
    }
    const text = await readInput(options, stdin);
    const url = /^https?:\/\/[^\s]+$/i.test(text.trim()) ? text.trim() : undefined;
    const result = await analyze({ text: url ? undefined : text, url, apiUrl: options.apiUrl, timeoutSeconds: options.timeout, fetchImpl });
    if (options.json) renderJson(result, stdout); else renderHuman(result, stdout);
    return exitCodeFor(result);
  } catch (error) {
    stderr.write(`Error: ${sanitizeTerminal(error instanceof Error ? error.message : "CyberSentinel CLI failed.")}\n`);
    return EXIT_CODES.ERROR;
  }
}

export async function main() {
  return run(process.argv.slice(2));
}
