"use strict";

// Initialize a new isolated lab database. Never erase existing data on startup.
const { MongoClient } = require("mongodb");
const bcrypt = require("bcrypt-nodejs");
const { db: uri } = require("../config/config");

function seedPassword(name) {
    const value = process.env[name];
    if (!value || !/^[a-f0-9]{32}$/.test(value)) {
        throw new Error("Missing or invalid bootstrap password");
    }
    return bcrypt.hashSync(value, bcrypt.genSaltSync(10));
}

async function initialize() {
    const db = await MongoClient.connect(uri);
    try {
        const users = db.collection("users");
        const allocations = db.collection("allocations");
        const counters = db.collection("counters");
        const existing = await users.count();
        if (existing > 0) {
            const admin = await users.findOne({ _id: 1, isAdmin: true });
            const counter = await counters.findOne({ _id: "userId" });
            if (!admin || !counter || await allocations.count() < 3) {
                throw new Error("Incomplete database initialization");
            }
            console.log("Existing database retained");
            return;
        }
        if (await counters.count() || await allocations.count()) {
            throw new Error("Incomplete database initialization");
        }
        const records = [
            { _id: 1, userName: "admin", firstName: "Node Goat", lastName: "Admin",
                password: seedPassword("BOOTSTRAP_ADMIN_PASSWORD"), isAdmin: true },
            { _id: 2, userName: "user1", firstName: "John", lastName: "Doe",
                benefitStartDate: "2030-01-10", password: seedPassword("BOOTSTRAP_USER1_PASSWORD") },
            { _id: 3, userName: "user2", firstName: "Will", lastName: "Smith",
                benefitStartDate: "2025-11-30", password: seedPassword("BOOTSTRAP_USER2_PASSWORD") }
        ];
        const initialAllocations = records.map(user => {
            const stocks = Math.floor(Math.random() * 40) + 1;
            const funds = Math.floor(Math.random() * 40) + 1;
            return { userId: user._id, stocks, funds, bonds: 100 - stocks - funds };
        });
        await users.insertMany(records);
        await counters.insertOne({ _id: "userId", seq: 3 });
        await allocations.insertMany(initialAllocations);
        console.log("Database initialization completed");
    } finally {
        await db.close();
    }
}

initialize().catch(() => {
    console.error("Database initialization failed (check configuration and database state)");
    process.exitCode = 1;
});
