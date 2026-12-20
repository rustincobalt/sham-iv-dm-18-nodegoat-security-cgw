"use strict";

const assert = require("assert");
const http = require("http");
const path = require("path");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "../../nodegoat-baseline/nodegoat");

function request(method, url, data) {
    return new Promise((resolve, reject) => {
        const body = data ? new URLSearchParams(data).toString() : "";
        const headers = data ? {
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": Buffer.byteLength(body)
        } : {};

        const req = http.request({
            hostname: "127.0.0.1",
            port: 4001,
            path: url,
            method,
            headers,
            timeout: 7000
        }, res => {
            res.resume();
            res.on("end", () => resolve({
                status: res.statusCode,
                headers: res.headers
            }));
        });

        req.on("error", reject);
        req.on("timeout", () => req.destroy(new Error("Timeout")));
        req.end(body);
    });
}

function compose(args) {
    const result = spawnSync(
        "docker", ["compose", "-p", "nodegoat-baseline", ...args],
        { cwd: root, encoding: "utf8", timeout: 30000 }
    );

    if (result.error || result.status !== 0)
        throw new Error("Docker command failed");

    return (result.stdout || "") + (result.stderr || "");
}

function login() {
    return request("POST", "/login", {
        userName: "admin",
        password: "Admin_123"
    });
}

const tests = [
    ["V01", "Default credentials accepted", async () => {
        const res = await login();
        assert(res.status === 302 && res.headers.location === "/benefits");
    }],

    ["V02", "Clickjacking protection missing", async () => {
        const res = await request("GET", "/login");
        assert(res.status === 200);
        assert(!res.headers["x-frame-options"]);
        assert(!/frame-ancestors/i.test(
            res.headers["content-security-policy"] || ""
        ));
    }],

    ["V03", "HTTP login and insecure session cookie", async () => {
        const res = await login();
        assert(res.status === 302);

        const cookie = (res.headers["set-cookie"] || [])
            .find(c => c.startsWith("connect.sid="));

        assert(cookie);
        assert(!/;\s*Secure\b/i.test(cookie));
    }],

    ["V04", "Hardcoded session secret accepted", async () => {
        const output = compose([
            "exec", "-T", "web", "node", "-e",
            "require('./config/config')"
        ]);
        assert(output.includes("session_cookie_secret_key_here"));
    }],

    ["V05", "Sensitive information in startup logs", async () => {
        const logs = compose(["logs", "--no-color", "web"]);
        assert(logs.includes("session_cookie_secret_key_here"));
        assert(logs.includes("Admin_123"));
    }],

    ["V06", "Unauthenticated MongoDB read", async () => {
        compose([
            "exec", "-T", "mongo", "mongo",
            "--quiet", "nodegoat", "--eval",
            'var r=db.runCommand({find:"users",limit:1}); quit(r.ok===1?0:1)'
        ]);
    }]
];

(async () => {
    let confirmed = 0;

    for (const [id, title, test] of tests) {
        try {
            await test();
            confirmed++;
            console.log("VULNERABLE " + id + " -- " + title);
        } catch {
            console.log("UNCONFIRMED " + id + " -- " + title);
        }
    }

    console.log(confirmed + "/" + tests.length +
        " baseline weaknesses confirmed");

    process.exitCode = confirmed === tests.length ? 0 : 1;
})();
