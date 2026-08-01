# 🛡️ AI-Powered Phishing Detection Bot for WhatsApp Groups

An intelligent, high-performance WhatsApp security bot built with **Node.js** (`whatsapp-web.js`), **ONNX Machine Learning**, **Ollama Qwen AI**, and a real-time **Web Dashboard** via Express & Socket.IO.

- Built a real-time phishing URL detection system integrated with WhatsApp using whatsapp-web.js
- Trained a custom Logistic Regression ML model on 48 URL-based features extracted from Phishing_Legitimate dataset using scikit-learn
- Exported trained model to ONNX format for fast, lightweight inference in Node.js runtime
- Implemented whitelist-based domain filtering to reduce false positives
- System automatically scans every link shared in WhatsApp groups and flags phishing URLs in real-time

---

## ✨ Core Features

- 🔒 **AI Anti-Phishing & Link Protection**:
  - Extracts 25 pure lexical features from URLs and predicts phishing risk using a custom ONNX Random Forest model (`custom_model.onnx`).
  - **Fast DNS Resolution Check**: Instantly detects fake or non-existent domains (`.com`, `.net`, etc.) via DNS lookup in under 1 second.
  - **Suspicious TLD Auto-Flagging**: Instantly flags high-risk top-level domains (`.xyz`, `.top`, `.tk`, `.ml`, `.cf`, `.work`, `.click`, `.site`, etc.).
  - **Fast Unshortener**: Unshortens links (`bit.ly`, `tinyurl.com`, etc.) with a strict 1.5-second timeout.
  - **Parallel Processing**: Analyzes multiple links concurrently using `Promise.all`.
  - **Domain Whitelisting**: Skips scanning for trusted platforms (`google.com`, `github.com`, `youtube.com`, etc.).

- ⚠️ **Scam & Keyword Detection**:
  - Scans incoming messages for high-risk scam keywords (`hack`, `phishing`, `malware`, `otp`, `bank`, `login`, `lottery`, `urgent`, etc.).
  - **Mention Cleaning**: Automatically strips `@mentions` (e.g., `@Pandit`, `@Rahul`) before scanning to prevent false positives.

- 🤖 **Local Ollama AI Integration**:
  - Generates context-aware threat warnings and analysis using Ollama AI (`qwen3.5:2b`).
  - Includes a fast 2.5-second timeout with non-blocking fallback handling if Ollama is offline.

- 📊 **Real-time Web Dashboard & Live Terminal**:
  - Express + Socket.IO web dashboard hosted at `http://localhost:3000`.
  - Live statistics: Total Messages, Safe Links, Phishing Alerts, Suspicious Messages, and High Warnings.
  - Live terminal stream output powered by Socket.IO.

- 💬 **Bot Commands**:
  - `!ping` – Bot health test
  - `!hello` – Greeting
  - `!time` – Current IST time
  - `!date` – Today's date
  - `!echo [text]` – Repeat text
  - `!id` – Get Chat/User ID
  - `!info` – Sender profile info
  - `!groupinfo` – Group participant count & details
  - `!joke` – Random joke
  - `!quote` – Motivational quote
  - `!flip` – Coin flip (Heads/Tails)
  - `!roll` – Dice roll (1-6)
  - `!calc [expression]` – Mathematical calculator
  - `!ai [prompt]` – Chat with Ollama Qwen AI
  - `!help` – Command list

---

## 🛠️ Architecture & Tech Stack

- **Language & Runtime**: Node.js (CommonJS)
- **WhatsApp Client**: `whatsapp-web.js` + Puppeteer + `qrcode-terminal`
- **Machine Learning**: Python `scikit-learn` trained Random Forest exported to `onnxruntime-node` (`custom_model.onnx`)
- **LLM Integration**: Ollama (`qwen3.5:2b`)
- **Dashboard & Sockets**: Express.js + Socket.IO
- **Networking**: Node.js `dns.promises` + `fetch` API

---

## 🚀 Quick Start

### 1. Prerequisites
- [Node.js](https://nodejs.org/) (v18 or higher)
- [Git](https://git-scm.com/)
- *(Optional)* [Ollama](https://ollama.com/) with `qwen3.5:2b` model:
  ```bash
  ollama run qwen3.5:2b
  ```

### 2. Installation
```bash
# Clone the repository
git clone https://github.com/AayushN-001/my-whatsapp-bot.git
cd my-whatsapp-bot

# Install Node.js dependencies
npm install
```

### 3. Run the Bot
```bash
npm start
```

1. Scan the QR code printed in your terminal using WhatsApp (Linked Devices).
2. Open the Web Dashboard at `http://localhost:3000` to monitor live traffic and bot stats.

---

## 📂 Project Structure

```
my-whatsapp-bot/
├── index.js                  # Main WhatsApp bot logic & Express web server
├── inference.js              # Phishing detection engine, DNS check, and ONNX inference
├── train.py                  # Python script for training & exporting ONNX model
├── custom_model.onnx         # 25-feature Random Forest ONNX ML Model
├── test_inference.js         # Test suite for link detection
├── public/                   # Dashboard frontend assets (HTML, CSS, JS)
├── package.json              # Node.js dependencies & scripts
├── requirements.txt          # Python dependencies for model training
├── .gitignore                # Excludes WhatsApp auth, node_modules, and session files
└── README.md                 # Complete project documentation
```

---

## 🔒 Security & Privacy Notice

- **Session Data Privacy**: WhatsApp session data saved in `.wwebjs_auth/` contains private authentication keys. It is **strictly excluded** via `.gitignore`. **NEVER commit `.wwebjs_auth/` or `.env` files to GitHub.**
- **Local AI Processing**: ONNX ML inference and Ollama LLM execute 100% locally on your machine, ensuring user privacy and data security.

---

## 📜 License
This project is open-source and released under the [MIT License](LICENSE).
