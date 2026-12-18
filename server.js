
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const path = require("path");

const {
    createUser,
    findUserByIdentifier,
    findUserById,
    searchUsers,
    getOrCreateConversation,
    userCanAccessConversation,
    getConversations,
    getMessages,
    saveMessage
} = require("./database");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const sessionMiddleware = session({
    secret: process.env.SESSION_SECRET || "manichat-local-development-secret",
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: "lax",
        secure: false,
        maxAge: 7 * 24 * 60 * 60 * 1000
    }
});

app.use(express.json({ limit: "20kb" }));
app.use(sessionMiddleware);
app.use(express.static(path.join(__dirname, "public")));

io.engine.use(sessionMiddleware);

function requireLogin(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({ error: "ابتدا وارد حساب شوید." });
    }
    next();
}

function safeUser(user) {
    return {
        id: user.id,
        publicId: user.public_id,
        accountNumber: user.account_number,
        username: user.username,
        displayName: user.display_name
    };
}

// REGISTER
app.post("/api/register", async (req, res) => {
    try {
        const { username, displayName, password } = req.body;

        if (
            typeof username !== "string" ||
            typeof displayName !== "string" ||
            typeof password !== "string"
        ) {
            return res.status(400).json({ error: "اطلاعات ناقص است." });
        }

        const cleanUsername = username.trim().toLowerCase();
        const cleanName = displayName.trim();

        if (!/^[a-zA-Z0-9_]{3,20}$/.test(cleanUsername)) {
            return res.status(400).json({
                error: "نام کاربری باید ۳ تا ۲۰ حرف انگلیسی، عدد یا _ باشد."
            });
        }

        if (cleanName.length < 2 || cleanName.length > 40) {
            return res.status(400).json({
                error: "نام نمایشی باید ۲ تا ۴۰ حرف باشد."
            });
        }

        if (password.length < 8 || password.length > 128) {
            return res.status(400).json({
                error: "رمز عبور باید حداقل ۸ حرف باشد."
            });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        const user = createUser({
            username: cleanUsername,
            displayName: cleanName,
            passwordHash
        });

        req.session.userId = user.id;

        res.status(201).json({
            message: "حساب ساخته شد.",
            user: safeUser(user)
        });

    } catch (error) {
        if (String(error.message).includes("UNIQUE")) {
            return res.status(409).json({
                error: "این نام کاربری قبلاً استفاده شده است."
            });
        }

        console.error(error);
        res.status(500).json({ error: "ساخت حساب ناموفق بود." });
    }
});

// LOGIN
app.post("/api/login", async (req, res) => {
    try {
        const { identifier, password } = req.body;

        if (
            typeof identifier !== "string" ||
            typeof password !== "string"
        ) {
            return res.status(400).json({ error: "اطلاعات ورود ناقص است." });
        }

        const user = findUserByIdentifier(
            identifier.trim().toLowerCase()
        );

        if (!user || !(await bcrypt.compare(password, user.password_hash))) {
            return res.status(401).json({
                error: "شناسه یا رمز عبور اشتباه است."
            });
        }

        req.session.userId = user.id;

        res.json({
            message: "ورود موفق بود.",
            user: safeUser(user)
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({ error: "خطا در ورود." });
    }
});

// CURRENT USER
app.get("/api/me", requireLogin, (req, res) => {
    const user = findUserById(req.session.userId);

    if (!user) {
        return res.status(401).json({ error: "حساب پیدا نشد." });
    }

    res.json({ user: safeUser(user) });
});

// LOGOUT
app.post("/api/logout", (req, res) => {
    req.session.destroy(() => {
        res.json({ message: "خارج شدید." });
    });
});

// SEARCH USERS
app.get("/api/users/search", requireLogin, (req, res) => {
    const query = String(req.query.q || "").trim();

    if (query.length < 2 || query.length > 40) {
        return res.json({ users: [] });
    }

    const users = searchUsers(query, req.session.userId);
    res.json({ users: users.map(safeUser) });
});

// GET CONVERSATIONS
app.get("/api/conversations", requireLogin, (req, res) => {
    res.json({
        conversations: getConversations(req.session.userId)
    });
});

// CREATE OR OPEN PRIVATE CONVERSATION
app.post("/api/conversations", requireLogin, (req, res) => {
    const otherUserId = Number(req.body.userId);

    if (
        !Number.isSafeInteger(otherUserId) ||
        otherUserId <= 0 ||
        otherUserId === req.session.userId
    ) {
        return res.status(400).json({ error: "کاربر نامعتبر است." });
    }

    const otherUser = findUserById(otherUserId);

    if (!otherUser) {
        return res.status(404).json({ error: "کاربر پیدا نشد." });
    }

    const conversation = getOrCreateConversation(
        req.session.userId,
        otherUserId
    );

    res.json({
        conversation: {
            id: conversation.id,
            user: safeUser(otherUser)
        }
    });
});

// GET MESSAGES
app.get("/api/conversations/:id/messages", requireLogin, (req, res) => {
    const conversationId = Number(req.params.id);

    if (
        !Number.isSafeInteger(conversationId) ||
        !userCanAccessConversation(conversationId, req.session.userId)
    ) {
        return res.status(403).json({ error: "دسترسی مجاز نیست." });
    }

    res.json({
        messages: getMessages(conversationId)
    });
});

// SOCKET AUTHENTICATION
io.use((socket, next) => {
    const userId = socket.request.session?.userId;

    if (!userId || !findUserById(userId)) {
        return next(new Error("ابتدا وارد حساب شوید."));
    }

    socket.userId = userId;
    next();
});

// REAL-TIME PRIVATE CHAT
io.on("connection", (socket) => {
    console.log("Connected user:", socket.userId);

    socket.on("join conversation", (conversationId, callback) => {
        conversationId = Number(conversationId);

        if (
            !Number.isSafeInteger(conversationId) ||
            !userCanAccessConversation(conversationId, socket.userId)
        ) {
            if (typeof callback === "function") {
                callback({ error: "دسترسی مجاز نیست." });
            }
            return;
        }

        socket.join("conversation:" + conversationId);

        if (typeof callback === "function") {
            callback({ success: true });
        }
    });

    socket.on("send message", (data, callback) => {
        try {
            const conversationId = Number(data?.conversationId);
            const message = data?.text;

            if (
                !Number.isSafeInteger(conversationId) ||
                typeof message !== "string" ||
                !message.trim() ||
                message.length > 2000 ||
                !userCanAccessConversation(conversationId, socket.userId)
            ) {
                if (typeof callback === "function") {
                    callback({ error: "پیام یا گفت‌وگو نامعتبر است." });
                }
                return;
            }

            const cleanMessage = message.trim();

            const result = saveMessage(
                conversationId,
                socket.userId,
                cleanMessage
            );

            const user = findUserById(socket.userId);

            const savedMessage = {
                id: Number(result.lastInsertRowid),
                conversationId,
                senderId: socket.userId,
                text: cleanMessage,
                displayName: user.display_name,
                username: user.username,
                createdAt: new Date().toISOString()
            };

            io.to("conversation:" + conversationId)
                .emit("new message", savedMessage);

            if (typeof callback === "function") {
                callback({ success: true });
            }

        } catch (error) {
            console.error(error);

            if (typeof callback === "function") {
                callback({ error: "ارسال پیام ناموفق بود." });
            }
        }
    });

    socket.on("disconnect", () => {
        console.log("Disconnected user:", socket.userId);
    });
});

server.listen(process.env.PORT || 3000, "0.0.0.0", () => {
    console.log("ManiChat is running on http://localhost:3000");
});
