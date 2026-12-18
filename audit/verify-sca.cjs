
const fs = require("fs");
const semver = require("semver");

const audit = require("./before/sca/npm-audit.json");
const lock = require("../nodegoat/package-lock.json");
const pkg = require("../nodegoat/package.json");

const results = Object.values(audit.vulnerabilities).map(v => {
    const versions = (v.nodes || []).map(path =>
        lock.packages[path]?.version
    );

    const matches = versions.filter(version =>
        version && semver.satisfies(version, v.range, {
    includePrerelease: true
})
    );

    const own = v.via.some(x => typeof x === "object");
    const inherited = v.via.some(x => typeof x === "string");

    const direct = Boolean(
        pkg.dependencies?.[v.name] ||
        pkg.devDependencies?.[v.name]
    );

    return {
        package: v.name,
        severity: v.severity,
        type: direct ? "direct" : "transitive",
        origin: own && inherited ? "both" :
                own ? "own" : "inherited",
        versions: [...new Set(versions)].join("; "),
        range: v.range,
        result: versions.length > 0 &&
                matches.length === versions.length &&
                direct === v.isDirect
                ? "TP" : "REVIEW"
    };
});

const columns = Object.keys(results[0]);

const csv = [
    columns.join(","),
    ...results.map(row => columns.map(key =>
        '"' + String(row[key]).replace(/"/g, '""') + '"'
    ).join(","))
].join("\n");

fs.writeFileSync(
    "audit/before/sca/verification.csv", csv
);

console.table({
    total: results.length,
    TP: results.filter(x => x.result === "TP").length,
    review: results.filter(x => x.result === "REVIEW").length
});

console.table(results.filter(x => x.result === "REVIEW"));

const missing = [];
let checked = 0;

for (const v of Object.values(audit.vulnerabilities)) {
    for (const dependency of v.via) {
        if (typeof dependency !== "string") continue;

        checked++;

        const target = audit.vulnerabilities[dependency];

        const exists = target?.nodes.some(
            path => lock.packages[path]?.version
        );

        if (!exists) {
            missing.push({
                package: v.name,
                dependency
            });
        }
    }
}

console.table({
    inheritedReferences: checked,
    confirmed: checked - missing.length,
    unresolved: missing.length
});

console.table(missing);