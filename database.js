
require("dotenv").config();

const { Pool } = require("pg");

if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL در فایل .env تنظیم نشده است.");
}

const db = new Pool({
    connectionString: process.env.DATABASE_URL,
    max: 5
});

async function initDatabase() {
    await db.query(`
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            public_id TEXT NOT NULL UNIQUE,
            account_number TEXT NOT NULL UNIQUE,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS conversations (
            id SERIAL PRIMARY KEY,
            user1_id INTEGER NOT NULL REFERENCES users(id),
            user2_id INTEGER NOT NULL REFERENCES users(id),
            created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user1_id, user2_id),
            CHECK (user1_id < user2_id)
        );

        CREATE TABLE IF NOT EXISTS messages (
            id SERIAL PRIMARY KEY,
            conversation_id INTEGER NOT NULL REFERENCES conversations(id),
            sender_id INTEGER NOT NULL REFERENCES users(id),
            text TEXT NOT NULL,
            created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
        );

        CREATE INDEX IF NOT EXISTS messages_conversation_idx
        ON messages(conversation_id, id);
    `);

    console.log("PostgreSQL database is ready.");
}

function generatePublicId() {
    return "@" + String(
        Math.floor(1000000000 + Math.random() * 9000000000)
    );
}

function generateAccountNumber() {
    return String(
        100000 + Math.floor(Math.random() * 900000)
    );
}

async function createUser({ username, displayName, passwordHash }) {
    for (let attempt = 0; attempt < 20; attempt++) {
        try {
            const result = await db.query(`
                INSERT INTO users
                (public_id, account_number, username, display_name, password_hash)
                VALUES ($1, $2, $3, $4, $5)
                RETURNING id, public_id, account_number, username, display_name
            `, [
                generatePublicId(),
                generateAccountNumber(),
                username,
                displayName,
                passwordHash
            ]);

            return result.rows[0];
        } catch (error) {
            if (error.code !== "23505") throw error;

            if (error.constraint === "users_username_key") {
                throw error;
            }
        }
    }

    throw new Error("Could not generate unique IDs");
}

async function findUserByIdentifier(identifier) {
    const result = await db.query(`
        SELECT * FROM users
        WHERE public_id = $1
        OR account_number = $1
        OR username = $1
        LIMIT 1
    `, [identifier]);

    return result.rows[0] || null;
}

async function findUserById(id) {
    const result = await db.query(`
        SELECT id, public_id, account_number, username, display_name
        FROM users WHERE id = $1
    `, [id]);

    return result.rows[0] || null;
}

async function searchUsers(query, currentUserId) {
    const term = query.trim().replace(/^@/, "");

    const result = await db.query(`
        SELECT id, public_id, account_number, username, display_name
        FROM users
        WHERE id != $1
        AND (
            username ILIKE $2
            OR public_id = $3
            OR account_number = $4
            OR display_name ILIKE $5
        )
        LIMIT 20
    `, [
        currentUserId,
        `%${term}%`,
        "@" + term,
        term,
        `%${term}%`
    ]);

    return result.rows;
}

async function getOrCreateConversation(a, b) {
    const user1 = Math.min(a, b);
    const user2 = Math.max(a, b);

    await db.query(`
        INSERT INTO conversations (user1_id, user2_id)
        VALUES ($1, $2)
        ON CONFLICT (user1_id, user2_id) DO NOTHING
    `, [user1, user2]);

    const result = await db.query(`
        SELECT * FROM conversations
        WHERE user1_id = $1 AND user2_id = $2
    `, [user1, user2]);

    return result.rows[0];
}

async function userCanAccessConversation(conversationId, userId) {
    const result = await db.query(`
        SELECT id FROM conversations
        WHERE id = $1 AND (user1_id = $2 OR user2_id = $2)
    `, [conversationId, userId]);

    return result.rowCount > 0;
}

async function getConversations(userId) {
    const result = await db.query(`
        SELECT c.id AS conversation_id,
               u.id AS user_id,
               u.username,
               u.display_name,
               u.public_id,
               u.account_number,
               (
                   SELECT text FROM messages
                   WHERE conversation_id = c.id
                   ORDER BY id DESC LIMIT 1
               ) AS last_message
        FROM conversations c
        JOIN users u ON u.id =
            CASE WHEN c.user1_id = $1 THEN c.user2_id ELSE c.user1_id END
        WHERE c.user1_id = $1 OR c.user2_id = $1
        ORDER BY c.id DESC
    `, [userId]);

    return result.rows;
}

async function getMessages(conversationId) {
    const result = await db.query(`
        SELECT m.id, m.sender_id, m.text, m.created_at,
               u.display_name, u.username
        FROM messages m
        JOIN users u ON u.id = m.sender_id
        WHERE m.conversation_id = $1
        ORDER BY m.id ASC
        LIMIT 200
    `, [conversationId]);

    return result.rows;
}

async function saveMessage(conversationId, senderId, text) {
    const result = await db.query(`
        INSERT INTO messages (conversation_id, sender_id, text)
        VALUES ($1, $2, $3)
        RETURNING id, created_at
    `, [conversationId, senderId, text]);

    return result.rows[0];
}

module.exports = {
    db,
    initDatabase,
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
