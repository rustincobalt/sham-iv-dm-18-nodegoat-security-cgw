"use strict";

function requiredHex(name) {
    const value = process.env[name];
    if (!value || !/^[a-f0-9]{64}$/.test(value)) {
        throw new Error(name + " must be a 64-character generated hex value");
    }
    return value;
}
const cookieSecret = requiredHex("COOKIE_SECRET");
const cryptoKey = requiredHex("CRYPTO_KEY");
const mongoPassword = requiredHex("MONGO_APP_PASSWORD");
module.exports = {
    port: process.env.PORT || 4000,
    db: "mongodb://nodegoat_app:" + encodeURIComponent(mongoPassword) + "@mongo:27017/nodegoat?authSource=nodegoat",
    cookieSecret,
    cryptoKey,
    cryptoAlgo: "aes256",
    hostName: "localhost",
    environmentalScripts: []
};
