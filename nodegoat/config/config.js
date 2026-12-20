"use strict";

const allConf = require("./env/all");
const env = process.env.NODE_ENV || "production";
if (!["development", "production", "test"].includes(env)) {
    throw new Error("Invalid NODE_ENV");
}
const envConf = require("./env/" + env);
// Never print the merged config: it contains credentials.
module.exports = { ...allConf, ...envConf };
