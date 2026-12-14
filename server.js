
require("dotenv").config();

const express = require("express");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

// بررسی تنظیمات امنیتی
if (!process.env.SESSION_SECRET) {
    throw new Error("SESSION_SECRET در فایل .env تنظیم نشده است.");
}

// اتصال به دیتابیس
const db = new Database(path.join(__dirname, "database.db"));

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

// ساخت جدول کاربران
db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        firstName TEXT NOT NULL,
        lastName TEXT NOT NULL,
        nationalCode TEXT NOT NULL,
        phone TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        createdAt TEXT DEFAULT CURRENT_TIMESTAMP
    );
`);

// تنظیمات امنیتی
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: [
                "'self'",
                "'unsafe-inline'",
                "https://fonts.googleapis.com"
            ],
            fontSrc: [
                "'self'",
                "https://fonts.gstatic.com"
            ],
            imgSrc: [
                "'self'",
                "data:",
                "https://images.unsplash.com"
            ],
            scriptSrc: [
                "'self'",
                "'unsafe-inline'"
            ]
        }
    }
}));

app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false }));

// فقط صفحات HTML قابل دسترسی هستند
app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/index.html", (req, res) => {
    res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/login.html", (req, res) => {
    res.sendFile(path.join(__dirname, "login.html"));
});

app.get("/signin.html", (req, res) => {
    res.sendFile(path.join(__dirname, "signin.html"));
});

// تنظیم نشست کاربران
app.use(session({
    name: "zayer.sid",

    store: new SQLiteStore({
        db: "sessions.db",
        dir: __dirname
    }),

    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,

    cookie: {
        httpOnly: true,
        sameSite: "lax",
        secure: process.env.NODE_ENV === "production",
        maxAge: 24 * 60 * 60 * 1000
    }
}));

// محدودیت درخواست‌های ورود و ثبت‌نام
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: true,
    legacyHeaders: false
});

// تابع پاکسازی متن
function cleanText(value) {
    return typeof value === "string" ? value.trim() : "";
}

// =====================================
// ثبت نام
// =====================================

app.post("/api/register", authLimiter, async (req, res) => {
    try {
        const firstName = cleanText(req.body.firstName);
        const lastName = cleanText(req.body.lastName);
        const nationalCode = cleanText(req.body.nationalCode);
        const phone = cleanText(req.body.phone);
        const email = cleanText(req.body.email).toLowerCase();
        const password = req.body.password;

        // بررسی فیلدها
        if (
            !firstName ||
            !lastName ||
            !nationalCode ||
            !phone ||
            !email ||
            !password
        ) {
            return res.status(400).json({
                message: "تمام فیلدها را تکمیل کنید."
            });
        }

        // بررسی نام و نام خانوادگی
        if (firstName.length > 60 || lastName.length > 60) {
            return res.status(400).json({
                message: "نام یا نام خانوادگی بیش از حد طولانی است."
            });
        }

        // بررسی کد ملی
        if (!/^[0-9]{10}$/.test(nationalCode)) {
            return res.status(400).json({
                message: "کد ملی باید دقیقاً ۱۰ رقم باشد."
            });
        }

        // بررسی شماره موبایل
        if (!/^09[0-9]{9}$/.test(phone)) {
            return res.status(400).json({
                message: "شماره موبایل معتبر نیست."
            });
        }

        // بررسی ایمیل
        if (
            email.length > 254 ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
        ) {
            return res.status(400).json({
                message: "آدرس ایمیل معتبر نیست."
            });
        }

        // بررسی رمز عبور
        if (
            typeof password !== "string" ||
            password.length < 8 ||
            Buffer.byteLength(password, "utf8") > 72
        ) {
            return res.status(400).json({
                message: "رمز عبور باید حداقل ۸ کاراکتر باشد."
            });
        }

        // جلوگیری از ایمیل تکراری
        const existingUser = db.prepare(
            "SELECT id FROM users WHERE email = ?"
        ).get(email);

        if (existingUser) {
            return res.status(409).json({
                message: "این ایمیل قبلاً ثبت شده است."
            });
        }

        // هش کردن رمز عبور
        const hashedPassword = await bcrypt.hash(password, 12);

        // ذخیره اطلاعات کاربر
        db.prepare(`
            INSERT INTO users (
                firstName,
                lastName,
                nationalCode,
                phone,
                email,
                password
            )
            VALUES (?, ?, ?, ?, ?, ?)
        `).run(
            firstName,
            lastName,
            nationalCode,
            phone,
            email,
            hashedPassword
        );

        res.status(201).json({
            message: "ثبت نام با موفقیت انجام شد."
        });

    } catch (error) {
        if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
            return res.status(409).json({
                message: "این ایمیل قبلاً ثبت شده است."
            });
        }

        console.error("Register Error:", error);

        res.status(500).json({
            message: "خطای داخلی سرور."
        });
    }
});

// =====================================
// ورود کاربران
// =====================================

app.post("/api/login", authLimiter, async (req, res) => {
    try {
        const email = cleanText(req.body.email).toLowerCase();
        const password = req.body.password;

        if (!email || typeof password !== "string" || !password) {
            return res.status(400).json({
                message: "ایمیل و رمز عبور را وارد کنید."
            });
        }

        // پیدا کردن کاربر
        const user = db.prepare(
            "SELECT * FROM users WHERE email = ?"
        ).get(email);

        if (!user) {
            return res.status(401).json({
                message: "ایمیل یا رمز عبور اشتباه است."
            });
        }

        // بررسی رمز عبور
        const passwordCorrect = await bcrypt.compare(
            password,
            user.password
        );

        if (!passwordCorrect) {
            return res.status(401).json({
                message: "ایمیل یا رمز عبور اشتباه است."
            });
        }

        // ساخت نشست جدید
        req.session.regenerate((error) => {
            if (error) {
                return res.status(500).json({
                    message: "خطا در ایجاد نشست."
                });
            }

            req.session.userId = user.id;

            req.session.save((saveError) => {
                if (saveError) {
                    return res.status(500).json({
                        message: "خطا در ذخیره نشست."
                    });
                }

                res.json({
                    message: "ورود موفقیت آمیز بود.",
                    user: {
                        id: user.id,
                        firstName: user.firstName,
                        lastName: user.lastName,
                        email: user.email
                    }
                });
            });
        });

    } catch (error) {
        console.error("Login Error:", error);

        res.status(500).json({
            message: "خطای داخلی سرور."
        });
    }
});

// =====================================
// دریافت اطلاعات کاربر وارد شده
// =====================================

app.get("/api/me", (req, res) => {
    if (!req.session.userId) {
        return res.status(401).json({
            message: "کاربر وارد حساب نشده است."
        });
    }

    const user = db.prepare(`
        SELECT
            id,
            firstName,
            lastName,
            nationalCode,
            phone,
            email,
            createdAt
        FROM users
        WHERE id = ?
    `).get(req.session.userId);

    if (!user) {
        return res.status(404).json({
            message: "کاربر پیدا نشد."
        });
    }

    res.json({
        user: user
    });
});

// =====================================
// خروج از حساب
// =====================================

app.post("/api/logout", (req, res) => {
    req.session.destroy((error) => {
        if (error) {
            return res.status(500).json({
                message: "خطا در خروج از حساب."
            });
        }

        res.clearCookie("zayer.sid", {
            httpOnly: true,
            sameSite: "lax",
            secure: process.env.NODE_ENV === "production"
        });

        res.json({
            message: "با موفقیت از حساب خارج شدید."
        });
    });
});

// =====================================
// صفحه پیدا نشد
// =====================================

app.use((req, res) => {
    res.status(404).json({
        message: "مسیر مورد نظر پیدا نشد."
    });
});

// اجرای سرور
app.listen(PORT, () => {
    console.log("================================");
    console.log("ZayerSara Server is Running");
    console.log(`http://localhost:${PORT}`);
    console.log("================================");
});
