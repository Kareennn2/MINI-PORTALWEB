const multer = require("multer");
const crypto = require("crypto");
const fs = require("fs");

const upload = multer({
    limits: { fileSize: 1024 * 1024 }, // 1MB
    fileFilter(req, file, cb) {
        if (!file.originalname.endsWith(".pdf")) {
            cb(new Error("Solo se permiten archivos PDF"));
        }
        cb(null, true);
    }
});
