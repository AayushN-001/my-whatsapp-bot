const socket = io();

// UI Elements
const statusBadge = document.getElementById('status-badge');
const statusText = document.getElementById('status-text');
const qrContainer = document.getElementById('qr-container');
const qrcodeElement = document.getElementById('qrcode');
const qrOverlay = document.getElementById('qr-overlay');
const botInfo = document.getElementById('bot-info');
const logContainer = document.getElementById('log-container');

// Stats Elements
const statMsgs = document.getElementById('stat-msgs');
const statSafe = document.getElementById('stat-safe');
const statPhishing = document.getElementById('stat-phishing');

let qrCodeInstance = null;

// Helpers
function formatTime(dateStr) {
    const d = dateStr ? new Date(dateStr) : new Date();
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function addLog(type, message, details = '') {
    const entry = document.createElement('div');
    entry.className = `log-entry ${type}`;
    
    let contentHtml = `<span class="log-time">${formatTime()}</span><div class="log-msg">`;
    
    if (details) {
        contentHtml += `<span class="log-sender">${details}:</span> `;
    }
    contentHtml += `${message}</div>`;
    
    entry.innerHTML = contentHtml;
    
    logContainer.prepend(entry);
    // Auto scroll to top
    logContainer.scrollTop = 0;
}

function updateStatus(status) {
    statusBadge.className = 'status-badge ' + status.toLowerCase();
    statusText.innerText = status.toUpperCase();
}

// Socket Events
socket.on('connect', () => {
    addLog('system', 'Connected to local Dashboard server.');
});

socket.on('disconnect', () => {
    updateStatus('disconnected');
    addLog('system', 'Lost connection to Dashboard server.');
});

socket.on('bot_status', (data) => {
    updateStatus(data.status);
    
    if (data.status === 'ready' || data.status === 'authenticated') {
        qrOverlay.classList.add('active');
        setTimeout(() => {
            qrContainer.style.display = 'none';
            botInfo.style.display = 'block';
        }, 1000);
        addLog('system', `Bot status changed to: ${data.status.toUpperCase()}`);
    } else if (data.status === 'disconnected') {
        qrContainer.style.display = 'flex';
        botInfo.style.display = 'none';
        qrOverlay.classList.remove('active');
        qrcodeElement.innerHTML = '';
        addLog('system', 'Bot disconnected from WhatsApp.');
    }
});

socket.on('qr_code', (qrStr) => {
    updateStatus('connecting');
    addLog('system', 'New QR Code generated. Awaiting scan...');
    
    qrcodeElement.innerHTML = '';
    qrCodeInstance = new QRCode(qrcodeElement, {
        text: qrStr,
        width: 200,
        height: 200,
        colorDark : "#050505",
        colorLight : "#ffffff",
        correctLevel : QRCode.CorrectLevel.L
    });
});

socket.on('stats', (stats) => {
    statMsgs.innerText = stats.messages;
    statSafe.innerText = stats.safeLinks;
    statPhishing.innerText = stats.phishingLinks;
    const statSuspicious = document.getElementById('stat-suspicious');
    if (statSuspicious) {
        statSuspicious.innerText = stats.suspiciousMsgs || 0;
    }
    const statHighWarnings = document.getElementById('stat-high-warnings');
    if (statHighWarnings) {
        statHighWarnings.innerText = stats.highWarnings || 0;
    }
});

socket.on('chat_msg', (data) => {
    addLog('message', data.body, data.sender);
});

socket.on('link_scanned', (data) => {
    const isPhishing = data.isPhishing;
    if (isPhishing) {
        addLog('phishing', `🚨 Phishing link blocked! ${data.urls.join(', ')}`, data.sender);
    } else {
        addLog('safe', `✅ Link scanned and safe: ${data.urls.join(', ')}`, data.sender);
    }
});

// Professional Terminal Logic
const term = new Terminal({
    theme: {
        background: '#050505',
        foreground: '#ffffff',
        cursor: '#00d2ff',
        selection: 'rgba(0, 210, 255, 0.3)'
    },
    fontFamily: '"JetBrains Mono", monospace',
    fontSize: 14,
    cursorBlink: true,
    convertEol: true // Important to correctly render line endings
});

const fitAddon = new FitAddon.FitAddon();
term.loadAddon(fitAddon);

const xtermContainer = document.getElementById('xterm-container');
if (xtermContainer) {
    term.open(xtermContainer);
    fitAddon.fit();

    // Re-fit on window resize
    window.addEventListener('resize', () => {
        fitAddon.fit();
    });

    // Write a welcome message
    term.write('\x1b[34m[System]\x1b[0m Terminal initialized. Listening to backend lifecycle...\r\n');
}

// Receive raw stdout/stderr from backend
socket.on('terminal_data', (data) => {
    term.write(data);
});
