
const Database = require("better-sqlite3");
const path = require("path");

const db = new Database(path.join(__dirname, "manichat.db"));

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    public_id TEXT NOT NULL UNIQUE,
    account_number TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user1_id INTEGER NOT NULL,
    user2_id INTEGER NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user1_id, user2_id),
    FOREIGN KEY(user1_id) REFERENCES users(id),
    FOREIGN KEY(user2_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL,
    sender_id INTEGER NOT NULL,
    text TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(conversation_id) REFERENCES conversations(id),
    FOREIGN KEY(sender_id) REFERENCES users(id)
);
`);

function generatePublicId() {
    return "@" + Math.floor(1000000000 + Math.random() * 9000000000);
}

function generateAccountNumber() {
    return String(100000 + Math.floor(Math.random() * 900000));
}

function createUser({ username, displayName, passwordHash }) {
    for (let attempt = 0; attempt < 20; attempt++) {
        try {
            const result = db.prepare(`
                INSERT INTO users
                (public_id, account_number, username, display_name, password_hash)
                VALUES (?, ?, ?, ?, ?)
            `).run(
                generatePublicId(),
                generateAccountNumber(),
                username,
                displayName,
                passwordHash
            );

            return db.prepare(`
                SELECT id, public_id, account_number, username, display_name
                FROM users WHERE id = ?
            `).get(result.lastInsertRowid);

        } catch (error) {
            if (error.code !== "SQLITE_CONSTRAINT_UNIQUE") throw error;
        }
    }

    throw new Error("Could not generate unique IDs");
}

function findUserByIdentifier(identifier) {
    return db.prepare(`
        SELECT * FROM users
        WHERE public_id = ?
        OR account_number = ?
        OR username = ?
    `).get(identifier, identifier, identifier);
}

function findUserById(id) {
    return db.prepare(`
        SELECT id, public_id, account_number, username, display_name
        FROM users WHERE id = ?
    `).get(id);
}

function searchUsers(query, currentUserId) {
    const term = query.trim().replace(/^@/, "");
    return db.prepare(`
        SELECT id, public_id, account_number, username, display_name
        FROM users
        WHERE id != ?
        AND (
            username LIKE ?
            OR public_id = ?
            OR account_number = ?
            OR display_name LIKE ?
        )
        LIMIT 20
    `).all(currentUserId, `%${term}%`, "@" + term, term, `%${term}%`);
}

function getOrCreateConversation(a, b) {
    const user1 = Math.min(a, b);
    const user2 = Math.max(a, b);

    db.prepare(`
        INSERT OR IGNORE INTO conversations (user1_id, user2_id)
        VALUES (?, ?)
    `).run(user1, user2);

    return db.prepare(`
        SELECT * FROM conversations
        WHERE user1_id = ? AND user2_id = ?
    `).get(user1, user2);
}

function userCanAccessConversation(conversationId, userId) {
    return !!db.prepare(`
        SELECT id FROM conversations
        WHERE id = ? AND (user1_id = ? OR user2_id = ?)
    `).get(conversationId, userId, userId);
}

function getConversations(userId) {
    return db.prepare(`
        SELECT c.id AS conversation_id,
               u.id AS user_id,
               u.username,
               u.display_name,
               u.public_id,
               u.account_number,
               (SELECT text FROM messages
                WHERE conversation_id = c.id
                ORDER BY id DESC LIMIT 1) AS last_message
        FROM conversations c
        JOIN users u ON u.id =
            CASE WHEN c.user1_id = ? THEN c.user2_id ELSE c.user1_id END
        WHERE c.user1_id = ? OR c.user2_id = ?
        ORDER BY c.id DESC
    `).all(userId, userId, userId);
}

function getMessages(conversationId) {
    return db.prepare(`
        SELECT m.id, m.sender_id, m.text, m.created_at,
               u.display_name, u.username
        FROM messages m
        JOIN users u ON u.id = m.sender_id
        WHERE m.conversation_id = ?
        ORDER BY m.id ASC
        LIMIT 200
    `).all(conversationId);
}

function saveMessage(conversationId, senderId, text) {
    return db.prepare(`
        INSERT INTO messages (conversation_id, sender_id, text)
        VALUES (?, ?, ?)
    `).run(conversationId, senderId, text);
}

module.exports = {
    db,
    createUser,
    findUserByIdentifier,
    findUserById,
    searchUsers,
    getOrCreateConversation,
    userCanAccessConversation,
    getConversations,
    getMessages,
    saveMessage
};
