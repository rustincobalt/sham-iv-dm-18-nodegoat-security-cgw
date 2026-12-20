"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const root = path.resolve(__dirname, "../nodegoat");
const file = path.join(root, ".env");
const names = {
    COOKIE_SECRET: 32, CRYPTO_KEY: 32, MONGO_ROOT_PASSWORD: 32,
    MONGO_APP_PASSWORD: 32, BOOTSTRAP_ADMIN_PASSWORD: 16,
    BOOTSTRAP_USER1_PASSWORD: 16, BOOTSTRAP_USER2_PASSWORD: 16
};
const content = Object.entries(names).map(([key, bytes]) =>
    key + "=" + crypto.randomBytes(bytes).toString("hex")).join("\n") + "\n";
fs.writeFileSync(file, content, { flag: "wx", mode: 0o600 });
fs.mkdirSync(path.join(root, "artifacts", "local-tls"), { recursive: true });
console.log("Generated local .env; values were not printed. Keep this file private.");
