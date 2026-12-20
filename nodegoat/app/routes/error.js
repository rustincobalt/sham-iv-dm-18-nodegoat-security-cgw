"use strict";

const errorHandler = (err, req, res, next) => {
    // Log a fixed message; raw errors may include sensitive data.
    console.error("Request failed");
    res.status(500).render("error-template", { error: "Internal server error" });
};

module.exports = { errorHandler };
