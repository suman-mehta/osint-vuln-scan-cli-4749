#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import { stdout, exit } from "node:process";
import { pipeline } from "node:stream/promises";

const args = process.argv.slice(2);

function printHelp() {
  stdout.write(`Usage: osint-vuln-scan --target <url|file>
`);
  exit(1);
}

if (args.length !== 2 || args[0] !== "--target") {
  printHelp();
}

const target = args[1];

async function fetchUrl(url) {
  return new Promise((resolvePromise, reject) => {
    const lib = url.startsWith("https://") ? httpsRequest : httpRequest;
    const req = lib(url, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolvePromise(data));
    });
    req.on("error", reject);
    req.end();
  });
}

function scanForPatterns(content) {
  const findings = [];
  const patterns = [
    { regex: /eval\s*\(/g, description: "Use of eval() can lead to code injection" },
    // Detect direct child_process.exec calls as well as any exec() usage
    { regex: /child_process\.exec\s*\(/g, description: "exec() may spawn unsafe shells" },
    { regex: /exec\s*\(/g, description: "exec() may spawn unsafe shells" },
    { regex: /process\.env\s*\[/g, description: "Direct env access without validation" }
  ];
  for (const { regex, description } of patterns) {
    // Reset lastIndex for global regexes to ensure consistent testing
    regex.lastIndex = 0;
    if (regex.test(content)) {
      findings.push(description);
    }
  }
  return findings;
}

async function handleFile(filePath) {
  const absolute = resolve(process.cwd(), filePath);
  const content = await readFile(absolute, "utf8");
  const findings = scanForPatterns(content);
  if (findings.length) {
    stdout.write(`Static analysis findings for ${filePath}:
`);
    for (const f of findings) {
      stdout.write(`- ${f}
`);
    }
  } else {
    stdout.write(`No static issues detected in ${filePath}.
`);
  }
}

async function handleUrl(url) {
  try {
    const data = await fetchUrl(url);
    const findings = scanForPatterns(data);
    if (findings.length) {
      stdout.write(`OSINT scan findings for ${url}:
`);
      for (const f of findings) {
        stdout.write(`- ${f}
`);
      }
    } else {
      stdout.write(`No obvious patterns found at ${url}.
`);
    }
  } catch (e) {
    stdout.write(`Failed to fetch ${url}: ${e.message}
`);
    exit(1);
  }
}

(async () => {
  if (target.startsWith("http://") || target.startsWith("https://")) {
    await handleUrl(target);
  } else {
    await handleFile(target);
  }
  exit(0);
})();