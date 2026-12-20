"use strict";
// Run locally from the repository root, after docker compose up.
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const https = require("https");
const http = require("http");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "../nodegoat");
const config = Object.fromEntries(fs.readFileSync(path.join(root, ".env"), "utf8")
    .split(/\r?\n/).filter(line => line && !line.startsWith("#")).map(line => {
        const i = line.indexOf("=");
        return [line.slice(0, i), line.slice(i + 1)];
    }));
const ca = fs.readFileSync(path.join(root, "artifacts/local-tls/server.crt"));

function request(method, url, data, cookie) {
    return new Promise((resolve, reject) => {
        const body = data ? new URLSearchParams(data).toString() : "";
        const headers = {};
        if (data) {
            headers["Content-Type"] = "application/x-www-form-urlencoded";
            headers["Content-Length"] = Buffer.byteLength(body);
        }
        if (cookie) headers.Cookie = cookie;
        const req = https.request({
            hostname: "127.0.0.1", port: 4000, path: url, method,
            ca, headers, timeout: 7000
        }, res => {
            res.resume();
            res.on("end", () => resolve({ status: res.statusCode, headers: res.headers }));
        });
        req.on("error", reject);
        req.on("timeout", () => req.destroy(new Error("Request timed out")));
        req.end(body);
    });
}
function compose(args) {
    const result = spawnSync("docker", ["compose", ...args], {
        cwd: root, encoding: "utf8", timeout: 30000, windowsHide: true
    });
    if (result.error || result.status === null) {
        throw new Error("Docker command could not complete");
    }
    return { status: result.status, output: (result.stdout || "") + (result.stderr || "") };
}
function login(userName, password) {
    return request("POST", "/login", { userName, password });
}
function cookieOf(response) {
    const cookies = response.headers["set-cookie"] || [];
    const cookie = cookies.find(value => value.startsWith("__Host-nodegoat="));
    assert(cookie, "Expected hardened session cookie");
    return cookie;
}
function plaintextRejected() {
    return new Promise(resolve => {
        const req = http.get({ hostname: "127.0.0.1", port: 4000, path: "/login", timeout: 5000 }, res => {
            res.resume();
            resolve(false);
        });
        req.on("error", err => resolve(["ECONNRESET", "EPIPE", "HPE_INVALID_CONSTANT"].includes(err.code)));
        req.on("timeout", () => { req.destroy(); resolve(false); });
    });
}

const tests = [
    ["V01", "Default credentials rejected; generated credentials work", async () => {
        for (const [user, oldPassword, secret, location] of [
            ["admin", "Admin_123", "BOOTSTRAP_ADMIN_PASSWORD", "/benefits"],
            ["user1", "User1_123", "BOOTSTRAP_USER1_PASSWORD", "/dashboard"],
            ["user2", "User2_123", "BOOTSTRAP_USER2_PASSWORD", "/dashboard"]
        ]) {
            const old = await login(user, oldPassword);
            assert(old.status === 200 && !old.headers["set-cookie"], "Old credentials were not rejected");
            const valid = await login(user, config[secret]);
            assert(valid.status === 302 && valid.headers.location === location, "Generated credentials failed");
            const cookie = cookieOf(valid).split(";")[0];
            const page = await request("GET", "/dashboard", null, cookie);
            assert(page.status === 200, "Authenticated dashboard failed");
        }
    }],
    ["V02", "Clickjacking protection and no X-Powered-By", async () => {
        const page = await request("GET", "/login");
        assert(page.status === 200, "Login page unavailable");
        assert(page.headers["x-frame-options"] === "DENY", "Missing X-Frame-Options");
        assert(/frame-ancestors\s+'none'/.test(page.headers["content-security-policy"] || ""), "Missing CSP frame restriction");
        assert(!page.headers["x-powered-by"], "Framework disclosure header present");
    }],
    ["V03", "TLS and secure session cookie", async () => {
        const response = await login("admin", config.BOOTSTRAP_ADMIN_PASSWORD);
        assert(response.status === 302, "HTTPS login failed");
        const cookie = cookieOf(response);
        for (const flag of [/;\s*Secure\b/i, /;\s*HttpOnly\b/i,
            /;\s*SameSite=Lax\b/i, /;\s*Path=\//i, /;\s*Expires=/i]) {
            assert(flag.test(cookie), "Missing required cookie attribute");
        }
        assert(await plaintextRejected(), "Plain HTTP was not demonstrably rejected");
    }],
    ["V04", "Missing or known old session secret fails closed", async () => {
        for (const value of ["", "session_cookie_secret_key_here"]) {
            const result = compose(["exec", "-T", "-e", "COOKIE_SECRET=" + value,
                "web", "node", "-e", "require('./config/config')"]);
            assert(result.status !== 0 && result.output.includes("COOKIE_SECRET must be"), "Weak/absent secret was not rejected");
        }
        const valid = compose(["exec", "-T", "web", "node", "-e", "require('./config/config')"]);
        assert(valid.status === 0 && !valid.output.includes(config.COOKIE_SECRET), "Valid secret unavailable or printed");
    }],
    ["V05", "Startup logs do not disclose configuration or passwords", async () => {
        const logs = compose(["logs", "--no-color", "web"]);
        assert(logs.status === 0 && logs.output.includes("Express HTTPS server listening"), "Fresh web startup evidence missing");
        assert(/Database initialization completed|Existing database retained/.test(logs.output), "Database log evidence missing");
        for (const value of [...Object.values(config), "Current Config:", "Users to insert:", "Admin_123",
            "session_cookie_secret_key_here", "a_secure_key_for_crypto_here",
            "v9dn0balpqas1pcc281tn5ood1"]) {
            assert(value && !logs.output.includes(value), "Sensitive value found in web logs");
        }
        assert(!/mongodb:\/\/[^\s]+:[^\s]+@/.test(logs.output), "Database credentials in logs");
        assert(!/\$2[aby]\$\d\d\$/.test(logs.output), "Password hash in logs");
    }],
    ["V06", "MongoDB requires authentication; app role is restricted", async () => {
        const noAuth = compose(["exec", "-T", "mongo", "mongo", "--quiet", "nodegoat",
            "--eval", 'var r=db.runCommand({find:"users",limit:1}); quit(r.code===13?0:1)']);
        assert(noAuth.status === 0, "Unauthenticated read did not return Unauthorized (13)");
        const authenticated = compose(["exec", "-T", "mongo", "sh", "-c",
            'mongo --quiet --username nodegoat_app --password "$MONGO_APP_PASSWORD" --authenticationDatabase nodegoat nodegoat --eval \'var u=db.users.findOne({_id:1}); var r=db.getSiblingDB("admin").runCommand({usersInfo:1}); quit(u && r.code===13 ? 0 : 1)\'']);
        assert(authenticated.status === 0, "Application role cannot read its DB or can inspect admin users");
    }]
];

(async () => {
    let failures = 0;
    for (const [id, title, test] of tests) {
        try {
            await test();
            console.log("PASS " + id + " " + title);
        } catch (err) {
            failures++;
            // Do not print request bodies, config, response headers or subprocess output.
            const detail = err instanceof assert.AssertionError ? err.message : "Connection or command error";
            console.log("FAIL " + id + " " + title + " -- " + detail);
        }
    }
    console.log((tests.length - failures) + "/" + tests.length + " regression tests passed");
    process.exitCode = failures ? 1 : 0;
})();
