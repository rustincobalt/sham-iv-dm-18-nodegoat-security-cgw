"use strict";
const fs = require("fs");
const path = require("path");
function load(stage, file) {
    return JSON.parse(fs.readFileSync(path.join(__dirname, stage, file), "utf8"));
}
function counts(items, field) {
    const out = {};
    for (const item of items) {
        const key = item[field];
        out[key] = (out[key] || 0) + 1;
    }
    return out;
}
const beforeSast = load("before", "sast/semgrep.json");
const afterSast = load("after", "sast/semgrep.json");
const beforeSca = load("before", "sca/npm-audit.json");
const afterSca = load("after", "sca/npm-audit.json");
const beforeSecrets = load("before", "secrets/gitleaks.json") || [];
const afterSecrets = load("after", "secrets/gitleaks.json") || [];
for (const [label, a, b] of [
    ["Semgrep", beforeSast.results, afterSast.results],
    ["npm audit", Object.values(beforeSca.vulnerabilities), Object.values(afterSca.vulnerabilities)],
    ["Gitleaks", beforeSecrets, afterSecrets]
]) {
    console.log(label + ": " + a.length + " -> " + b.length + " (delta " + (b.length - a.length) + ")");
}
for (const [label, a, b, key] of [
    ["SAST by rule", beforeSast.results, afterSast.results, "check_id"],
    ["SCA by severity", Object.values(beforeSca.vulnerabilities), Object.values(afterSca.vulnerabilities), "severity"],
    ["Secrets by rule", beforeSecrets, afterSecrets, "RuleID"]
]) {
    const x = counts(a, key), y = counts(b, key);
    console.log("\n" + label);
    for (const k of [...new Set([...Object.keys(x), ...Object.keys(y)])].sort()) {
        console.log(k + ": " + (x[k] || 0) + " -> " + (y[k] || 0));
    }
}
if (afterSast.errors && afterSast.errors.length) {
    console.log("WARNING: Semgrep reported errors; review the JSON before interpreting totals.");
}
