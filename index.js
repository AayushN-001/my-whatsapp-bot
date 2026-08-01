const { Client, LocalAuth, MessageMedia } = require('whatsapp-web.js');
const qrcode = require('qrcode-terminal');
const { checkPhishing } = require('./inference.js');
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const fs = require('fs');
const path = require('path');

// ─────────────────────────────────────────
//  EXPRESS & SOCKET.IO SERVER
// ─────────────────────────────────────────
const app = express();
const server = http.createServer(app);
const io = new Server(server);

// Intercept terminal output to stream to xterm.js safely
const originalStdoutWrite = process.stdout.write;
const originalStderrWrite = process.stderr.write;

let isWriting = false;

process.stdout.write = function(chunk, encoding, callback) {
    if (io && !isWriting) {
        isWriting = true;
        try {
            io.emit('terminal_data', chunk ? chunk.toString() : '');
        } catch (e) {}
        isWriting = false;
    }
    return originalStdoutWrite.apply(process.stdout, arguments);
};

process.stderr.write = function(chunk, encoding, callback) {
    if (io && !isWriting) {
        isWriting = true;
        try {
            io.emit('terminal_data', chunk ? chunk.toString() : '');
        } catch (e) {}
        isWriting = false;
    }
    return originalStderrWrite.apply(process.stderr, arguments);
};

// Global process error handlers to prevent backend server crash
process.on('uncaughtException', (err) => {
    console.error('⚠️ Uncaught Exception:', err.message || err);
});

process.on('unhandledRejection', (reason) => {
    console.error('⚠️ Unhandled Rejection:', reason);
});

app.use(express.static(path.join(__dirname, 'public')));

// Global persistent stats
const statsFile = path.join(__dirname, 'stats.json');
let stats = {
    messages: 0,
    safeLinks: 0,
    phishingLinks: 0,
    suspiciousMsgs: 0,
    highWarnings: 0
};

if (fs.existsSync(statsFile)) {
    try {
        const saved = JSON.parse(fs.readFileSync(statsFile, 'utf8'));
        stats = { ...stats, ...saved };
    } catch (e) {}
}

function saveStats() {
    try {
        fs.writeFileSync(statsFile, JSON.stringify(stats, null, 2));
    } catch (e) {}
    if (io) io.emit('stats', stats);
}

// Helper function for reliable replies in both Direct & Group chats
async function sendReply(msg, chat, text, options = {}) {
    try {
        if (chat && typeof chat.sendMessage === 'function') {
            return await chat.sendMessage(text, { quotedMessageId: msg.id?._serialized, ...options });
        }
    } catch (e) {}
    return await msg.reply(text);
}

// Helper function to extract non-empty sender name with complete fallback chain
function getSenderName(msg, contact) {
    let name = contact?.pushname || 
        contact?.name || 
        (contact?.number ? `+${contact.number}` : null) || 
        msg._data?.notifyName || 
        msg._data?.pushname || 
        msg.pushName;

    if (!name || typeof name !== 'string' || !name.trim()) {
        const id = msg.author || msg.from || '';
        const num = id.split('@')[0];
        name = num ? `+${num}` : 'User';
    }
    return name.trim();
}

// ─────────────────────────────────────────
//  OLLAMA (AI) HELPER WITH FAST TIMEOUT
// ─────────────────────────────────────────
async function askOllama(prompt) {
    try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 2500);

        const response = await fetch('http://localhost:11434/api/generate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model: 'qwen3.5:2b',
                prompt: prompt,
                think: false,
                stream: false
            }),
            signal: controller.signal
        });
        clearTimeout(timeoutId);

        if (!response.ok) throw new Error(`Ollama error: ${response.statusText}`);
        const data = await response.json();
        const cleanResponse = data.response ? data.response.replace(/<think>[\s\S]*?<\/think>/g, '').trim() : '';
        return cleanResponse || 'Security threat indicator detected in content.';
    } catch (error) {
        return '⚠️ Potential security risk detected. Do not click unverified links or share personal info!';
    }
}

io.on('connection', (socket) => {
    socket.emit('stats', stats);
});

server.listen(3000, () => {
    console.log('🌐 Web Dashboard running at http://localhost:3000');
});

// ─────────────────────────────────────────
//  CREATE CLIENT
// ─────────────────────────────────────────
const client = new Client({
    authStrategy: new LocalAuth(),
    webVersionCache: {
        type: 'remote',
        remotePath: 'https://raw.githubusercontent.com/wppconnect-team/wa-version/main/html/2.3000.1014111620-alpha.html',
    },
    puppeteer: {
        headless: true,
        args: [
            '--no-sandbox',
            '--disable-setuid-sandbox',
            '--disable-dev-shm-usage',
            '--disable-accelerated-2d-canvas',
            '--no-first-run',
            '--no-zygote',
            '--disable-gpu'
        ]
    }
});

// ─────────────────────────────────────────
//  QR CODE
// ─────────────────────────────────────────
client.on('qr', qr => {
    console.log('Scan the QR code below:');
    qrcode.generate(qr, { small: true });
    io.emit('qr_code', qr);
});

// ─────────────────────────────────────────
//  READY
// ─────────────────────────────────────────
client.on('ready', () => {
    console.log('✅ Bot is ready!');
    io.emit('bot_status', { status: 'ready' });
});

// ─────────────────────────────────────────
//  AUTH EVENTS
// ─────────────────────────────────────────
client.on('authenticated', () => {
    console.log('🔐 Authenticated successfully!');
    io.emit('bot_status', { status: 'authenticated' });
});

client.on('auth_failure', msg => {
    console.error('❌ Authentication failed:', msg);
});

client.on('disconnected', reason => {
    console.log('⚠️ Bot disconnected:', reason);
    io.emit('bot_status', { status: 'disconnected' });
    setTimeout(() => {
        try { client.initialize(); } catch (e) { console.error('Re-initialization error:', e); }
    }, 5000);
});

// ─────────────────────────────────────────
//  AUTO WELCOME NEW MEMBERS
// ─────────────────────────────────────────
client.on('group_join', async notification => {
    try {
        const chat = await notification.getChat();
        const contact = await notification.getContact();
        const name = contact.pushname || contact.number;
        chat.sendMessage(`👋 Welcome to the group, *${name}*! We're glad to have you here. 🎉\nType *!help* to see what I can do.`);
    } catch (e) {}
});

// ─────────────────────────────────────────
//  AUTO GOODBYE LEAVING MEMBERS
// ─────────────────────────────────────────
client.on('group_leave', async notification => {
    try {
        const chat = await notification.getChat();
        const contact = await notification.getContact();
        const name = contact.pushname || contact.number;
        chat.sendMessage(`👋 Goodbye, *${name}*! We'll miss you. 😢`);
    } catch (e) {}
});

// ─────────────────────────────────────────
//  MESSAGE HANDLER
// ─────────────────────────────────────────
client.on('message_create', async msg => {
    try {
        const body = (msg.body || '').trim();
        if (!body && !msg.hasMedia) return;

        let chat = null;
        try { chat = await msg.getChat(); } catch (e) {}

        let contact = null;
        try { contact = await msg.getContact(); } catch (e) {}

        const isGroup = chat?.isGroup || 
            msg.from?.endsWith('@g.us') || 
            msg.to?.endsWith('@g.us') || false;

        const chatName = chat?.name || 'Group Chat';
        const senderName = getSenderName(msg, contact);

        console.log(`💬 [${isGroup ? `Group: ${chatName}` : 'Direct'}] ${senderName}: ${body.substring(0, 80)}`);

        stats.messages++;
        io.emit('stats', stats);
        io.emit('chat_msg', { 
            sender: `${isGroup ? `[${chatName}] ` : ''}${senderName}`, 
            body: body.substring(0, 100)
        });

        // Bot ke apne messages ignore karo
        if (msg.fromMe && (
            body.includes('PHISHING') || 
            body.includes('SCAM') || 
            body.includes('ALERT') ||
            body.startsWith('🚨') || 
            body.startsWith('⚠️') ||
            body.startsWith('🏓') || 
            body.startsWith('👋') ||
            body.startsWith('🤖')
        )) return;

        // ─── COMMANDS ───
        if (body === '!ping') {
            return await msg.reply('🏓 Pong!');
        }
        if (body === '!hello') {
            return await msg.reply(`👋 Hello, *${senderName}*!`);
        }
        if (body === '!time') {
            const now = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
            return await msg.reply(`🕐 Current time (IST): ${now}`);
        }
        if (body === '!date') {
            const date = new Date().toLocaleDateString('en-IN', { timeZone: 'Asia/Kolkata' });
            return await msg.reply(`📅 Today's date: ${date}`);
        }
        if (body.startsWith('!echo ')) {
            return await msg.reply(`🔁 ${body.slice(6)}`);
        }
        if (body === '!id') {
            return await msg.reply(`🆔 Chat ID: ${chat?.id?._serialized || msg.from}`);
        }
        if (body.startsWith('!ai ')) {
            const prompt = body.slice(4);
            const aiResponse = await askOllama(prompt);
            return await msg.reply(`🤖 *AI Response:*\n━━━━━━━━━━━━━━\n${aiResponse}`);
        }
        if (body === '!info') {
            return await msg.reply(`👤 *Your Info*\n━━━━━━━━━━━━━━\n📛 Name: ${senderName}\n📱 Number: ${contact?.number || 'Unknown'}\n💬 Type: ${isGroup ? 'Group' : 'Private'}`);
        }
        if (body === '!groupinfo' && isGroup) {
            return await msg.reply(`👥 *Group Info*\n━━━━━━━━━━━━━━\n📛 Name: ${chatName}\n👤 Members: ${chat?.participants?.length || 'Unknown'}`);
        }
        if (body === '!joke') {
            const jokes = [
                "Why don't scientists trust atoms? Because they make up everything! 😄",
                "Why did the scarecrow win an award? Outstanding in his field! 🌾",
                "What do you call a fake noodle? An impasta! 🍝"
            ];
            return await msg.reply(jokes[Math.floor(Math.random() * jokes.length)]);
        }
        if (body === '!quote') {
            const quotes = [
                '"The only way to do great work is to love what you do." – Steve Jobs',
                '"In the middle of every difficulty lies opportunity." – Einstein',
            ];
            return await msg.reply(`💬 ${quotes[Math.floor(Math.random() * quotes.length)]}`);
        }
        if (body === '!flip') {
            return await msg.reply(`Coin flip: *${Math.random() < 0.5 ? 'Heads 🪙' : 'Tails 🪙'}*`);
        }
        if (body === '!roll') {
            return await msg.reply(`🎲 Dice: *${Math.floor(Math.random() * 6) + 1}*`);
        }
        if (body.startsWith('!calc ')) {
            const expr = body.slice(6);
            try {
                if (!/^[0-9+\-*/.() ]+$/.test(expr)) return await msg.reply('⚠️ Invalid expression.');
                return await msg.reply(`🧮 ${expr} = *${eval(expr)}*`);
            } catch { return await msg.reply('⚠️ Could not calculate.'); }
        }
        if (body === '!help') {
            return await msg.reply(`🤖 *Bot Commands*\n━━━━━━━━━━━━━━━\n!ping !hello !time !date\n!echo !id !info !groupinfo\n!joke !quote !flip !roll\n!calc [expr] !ai [prompt]\n\n🔒 Auto detects phishing links & scam messages!`);
        }

        // ─── COMMANDS KE BAAD NAHI AANA ───
        if (body.startsWith('!')) return;

        // ─── URL SCAN ───
        let hasPhishingLink = false;
        const linkRegex = /(?:https?:\/\/)?(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?::\d+)?(?:\/[^\s]*)?/gi;
        const matchedUrls = (body.match(linkRegex) || [])
            .map(u => u.trim().replace(/[.,!?)]+$/, ''))
            .filter(u => u.length > 3 && u.includes('.'));
        
        const uniqueUrls = [...new Set(matchedUrls)];

        if (uniqueUrls.length > 0) {
            try {
                const phishingResults = await checkPhishing(uniqueUrls);
                const isPhishing = phishingResults.some(r => r.isPhishing);

                io.emit('link_scanned', { sender: senderName, urls: uniqueUrls, isPhishing });

                if (isPhishing) {
                    hasPhishingLink = true;
                    stats.phishingLinks++;
                    io.emit('stats', stats);

                    const flaggedList = phishingResults
                        .filter(r => r.isPhishing)
                        .map(r => {
                            if (r.reason) {
                                return `⚠️ High Risk URL: ${r.url} (${r.reason})`;
                            }
                            return r.isShortened ? 
                                `⚠️ Short URL: ${r.url} → ${r.finalUrl}` : 
                                `⚠️ URL: ${r.url}`;
                        })
                        .join('\n');

                    const aiWarning = await askOllama(`Phishing/Fake link found: ${flaggedList}. Give 1 sentence warning.`);

                    await msg.reply(
                        `🚨 *PHISHING / FAKE LINK DETECTED!*\n━━━━━━━━━━━━━━\n👤 From: *${senderName}*\n\n${flaggedList}\n\n🔍 *AI Warning:* ${aiWarning}\n\n⛔ *DO NOT CLICK!*`
                    );
                } else {
                    stats.safeLinks++;
                    io.emit('stats', stats);
                    console.log(`[SAFE] Safe link from ${senderName}`);
                }
            } catch(e) {
                console.log('URL scan error:', e.message);
            }
        }

        // ─── KEYWORD SCAN ───
        if (!hasPhishingLink) {
            // Mentions (@Pandit, @Rahul, @919876543210 etc.) remove karke keyword scan karo
            const cleanBody = body.replace(/@\S+/g, '').trim();

            if (cleanBody) {
                const keywords = [
                    "hack", "phishing", "malware", "password", 
                    "login", "bank", "account", "verify", 
                    "urgent", "winner", "prize", "lottery", 
                    "otp", "pin", "free money", "click here"
                ];
                const lowerBody = cleanBody.toLowerCase();
                const found = keywords.filter(kw => lowerBody.includes(kw));

                if (found.length >= 2) {
                    stats.suspiciousMsgs++;
                    stats.highWarnings++;
                    io.emit('stats', stats);
                    console.log(`[HIGH WARNING] From ${senderName}: ${found.join(', ')}`);

                    const aiAnalysis = await askOllama(`Message: "${cleanBody}". Keywords: ${found.join(', ')}. 1-2 sentence threat analysis.`);

                    await msg.reply(
                        `🚨 *HIGH WARNING: SCAM DETECTED!*\n━━━━━━━━━━━━━━\n⚠️ Keywords: *${found.join(', ')}*\n\n🔍 *AI:* ${aiAnalysis}\n\n⛔ Do NOT share OTP or personal info!`
                    );
                } else if (found.length === 1) {
                    stats.suspiciousMsgs++;
                    io.emit('stats', stats);
                    console.log(`[ALERT] Suspicious from ${senderName}: ${found[0]}`);

                    await msg.reply(
                        `⚠️ *ALERT: Suspicious Message*\n━━━━━━━━━━━━━━\nFound: *${found[0]}*\n\n⛔ Be careful with this message!`
                    );
                }
            }
        }

    } catch (err) {
        console.error('❌ Error:', err.message);
    }
});

// ─────────────────────────────────────────
//  START THE BOT
// ─────────────────────────────────────────
client.initialize();
