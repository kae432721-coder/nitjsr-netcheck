#!/usr/bin/env node
/* ============================================================
   make-tranco-sample.js

   Generates tranco-sample.json: a reproducible, stratified random
   sample of the Tranco top-1M list, for estimating how much of the
   general web is reachable on a network.

   WHY A SAMPLE AND NOT THE WHOLE LIST
   -----------------------------------
   Probing 1,000,000 hosts from a browser is infeasible (tens of hours
   of sustained requests) and pointless: a random sample of 200 gives a
   reachability estimate with a margin of error around ±7 points at 95%
   confidence, which is all the precision the question deserves. It also
   keeps the tool a diagnostic rather than a scanner.

   WHY TRANCO AND NOT CISCO UMBRELLA
   ---------------------------------
   Umbrella ranks by raw DNS query volume, so roughly half its entries
   are not real websites — bare TLDs, ad and telemetry infrastructure,
   and over a thousand subdomains of google.com alone. Published
   measurements put its unreachability at ~28% on an *open* connection,
   which would swamp the signal we are trying to measure. Tranco
   aggregates several rankings and is built for stability and
   reproducibility, which is what a repeatable measurement needs.

   USAGE
   -----
     node make-tranco-sample.js            # download + sample
     node make-tranco-sample.js top-1m.csv # use a local CSV

   Requires: node 18+, and `unzip` on PATH when downloading.
   Re-run it to refresh; commit the regenerated tranco-sample.json so
   everyone's scans are comparable.
   ============================================================ */

"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");
const os = require("os");

const LIST_URL = "https://tranco-list.eu/top-1m.csv.zip";
const SEED = 20261218;          // change only if you intend a different sample
const PER_BAND = 50;
const BANDS = [
  [1, 1000, "top 1k"],
  [1001, 10000, "1k–10k"],
  [10001, 100000, "10k–100k"],
  [100001, 1000000, "100k–1M"]
];

// Deterministic PRNG (mulberry32) so the same seed always yields the
// same sample — results stay comparable between contributors.
function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

async function getCsv() {
  const local = process.argv[2];
  if (local) {
    console.log("Reading " + local);
    return fs.readFileSync(local, "utf8");
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tranco-"));
  const zipPath = path.join(tmp, "top-1m.csv.zip");
  console.log("Downloading " + LIST_URL);
  const res = await fetch(LIST_URL);
  if (!res.ok) throw new Error("download failed: HTTP " + res.status);
  fs.writeFileSync(zipPath, Buffer.from(await res.arrayBuffer()));
  console.log("Unzipping");
  return execFileSync("unzip", ["-p", zipPath], {
    encoding: "utf8", maxBuffer: 256 * 1024 * 1024
  });
}

function plausibleWebHost(d) {
  if (!d || d.indexOf(".") === -1) return false;          // bare TLD
  if (!/^[a-z0-9.-]+$/.test(d)) return false;             // punycode/junk
  if (/\.(arpa|invalid|local|localhost|test)$/.test(d)) return false;
  return true;
}

(async function main() {
  const csv = await getCsv();

  const ranked = [];
  for (const line of csv.split("\n")) {
    const i = line.indexOf(",");
    if (i < 1) continue;
    const rank = parseInt(line.slice(0, i), 10);
    const domain = line.slice(i + 1).trim().toLowerCase();
    if (!Number.isFinite(rank) || !plausibleWebHost(domain)) continue;
    ranked.push([rank, domain]);
  }
  if (ranked.length < 1000) throw new Error("parsed too few rows — is this a Tranco CSV?");
  console.log("Parsed " + ranked.length.toLocaleString() + " usable rows");

  const rnd = mulberry32(SEED);
  const hosts = [];
  const seen = new Set();

  for (const [lo, hi, label] of BANDS) {
    const pool = ranked.filter(([r]) => r >= lo && r <= hi);
    if (!pool.length) { console.warn("empty band: " + label); continue; }
    let picked = 0, guard = 0;
    while (picked < PER_BAND && guard++ < PER_BAND * 200) {
      const [rank, domain] = pool[Math.floor(rnd() * pool.length)];
      if (seen.has(domain)) continue;
      seen.add(domain);
      hosts.push({ host: domain, priority: 3, note: label + " · Tranco rank " + rank });
      picked++;
    }
    console.log("  " + label + ": " + picked + " sampled from " + pool.length.toLocaleString());
  }

  hosts.sort((a, b) => a.host.localeCompare(b.host));

  const out = {
    id: "tranco",
    name: "Tranco sample (general web)",
    optIn: true,
    generated: new Date().toISOString().slice(0, 10),
    seed: SEED,
    source: LIST_URL,
    method: PER_BAND + " domains sampled per rank band from " + BANDS.length
          + " bands, deterministic seed. A statistical estimate of general-web "
          + "reachability — not a verdict on any individual domain.",
    hosts
  };

  const dest = path.join(__dirname, "tranco-sample.json");
  fs.writeFileSync(dest, JSON.stringify(out, null, 2) + "\n");
  console.log("\nWrote " + dest + " — " + hosts.length + " hosts");
  console.log("Commit it so everyone scans the same sample.");
})().catch(e => { console.error("\nFailed: " + e.message); process.exit(1); });
