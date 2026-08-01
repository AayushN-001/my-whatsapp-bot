const ort = require('onnxruntime-node');
const path = require('path');
const dns = require('dns').promises;

let session = null;

async function initModel() {
    if (!session) {
        const modelPath = path.join(__dirname, 'custom_model.onnx');
        session = await ort.InferenceSession.create(modelPath);
    }
}

const whitelistDomains = [
    'huggingface.co',
    'youtube.com',
    'google.com',
    'github.com',
    'gehu.ac.in',
    'whatsapp.com',
    'wikipedia.org',
    'amazon.in',
    'amazon.com',
    'microsoft.com'
];

const shortenerDomains = [
    'bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'is.gd', 'oo.gd',
    'shorturl.at', 'rb.gy', 'tiny.cc', 'ow.ly', 'buff.ly', 'adf.ly'
];

const suspiciousTlds = [
    'xyz', 'top', 'work', 'click', 'download', 'site', 'online', 'vip', 
    'icu', 'buzz', 'club', 'link', 'monster', 'tech', 'tk', 'ml', 'cf', 
    'gq', 'ga', 'space', 'loan', 'racing', 'rest', 'fit', 'surf', 'cam',
    'bid', 'stream', 'trade', 'win', 'party', 'review', 'country', 'kim',
    'science', 'cricket', 'date', 'faith', 'accountant'
];

/**
 * Checks if a hostname uses a suspicious high-risk TLD.
 * @param {string} hostname 
 * @returns {boolean}
 */
function isSuspiciousTld(hostname) {
    if (!hostname) return false;
    const parts = hostname.toLowerCase().split('.');
    if (parts.length < 2) return false;
    const tld = parts[parts.length - 1];
    return suspiciousTlds.includes(tld);
}

/**
 * Fast DNS resolution check. Returns false if domain does not exist or DNS lookup fails/timeouts.
 * @param {string} domain 
 * @returns {Promise<boolean>}
 */
async function checkDomainDns(domain) {
    if (!domain) return false;
    try {
        await Promise.race([
            dns.lookup(domain),
            new Promise((_, reject) => setTimeout(() => reject(new Error('DNS Timeout')), 1500))
        ]);
        return true;
    } catch (e) {
        return false;
    }
}

/**
 * Resolves shortened URLs to their ultimate destination using HTTP redirects.
 */
async function unshortenUrl(inputUrl) {
    try {
        let currentUrl = inputUrl;
        if (!/^https?:\/\//i.test(currentUrl)) {
            currentUrl = 'http://' + currentUrl;
        }

        let urlObj;
        try {
            urlObj = new URL(currentUrl);
        } catch (e) {
            return inputUrl;
        }

        const hostname = urlObj.hostname.toLowerCase();
        const isShortener = shortenerDomains.some(d => hostname === d || hostname.endsWith('.' + d));

        if (!isShortener) return inputUrl;

        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 1500);

        const response = await fetch(currentUrl, {
            method: 'GET',
            redirect: 'follow',
            signal: controller.signal
        });
        clearTimeout(timeoutId);

        if (response && response.url && response.url !== currentUrl) {
            console.log(`🔗 Unshortened URL: ${inputUrl} -> ${response.url}`);
            return response.url;
        }
    } catch (err) {
        // Fallback to original URL if timeout or fetch failure occurs
    }
    return inputUrl;
}

/**
 * Extracts 25 pure lexical (URL structure) features matching train.py.
 * @param {string} urlString 
 * @returns {Float32Array} Array of 25 float32 features
 */
function extractFeatures(urlString) {
    const features = new Float32Array(25).fill(0);
    
    let normalized = urlString;
    if (!/^https?:\/\//i.test(normalized)) {
        normalized = 'http://' + normalized;
    }

    let urlObj;
    try {
        urlObj = new URL(normalized);
    } catch (e) {
        return features;
    }

    const hostname = urlObj.hostname;
    const pathname = urlObj.pathname;
    const search = urlObj.search;

    // 1. NumDots (Index 0)
    features[0] = (normalized.match(/\./g) || []).length;
    // 2. SubdomainLevel (Index 1)
    features[1] = Math.max(0, hostname.split('.').length - 2);
    // 3. PathLevel (Index 2)
    features[2] = pathname.split('/').filter(p => p.length > 0).length;
    // 4. UrlLength (Index 3)
    features[3] = normalized.length;
    // 5. NumDash (Index 4)
    features[4] = (normalized.match(/\-/g) || []).length;
    // 6. NumDashInHostname (Index 5)
    features[5] = (hostname.match(/\-/g) || []).length;
    // 7. AtSymbol (Index 6)
    features[6] = normalized.includes('@') ? 1 : 0;
    // 8. TildeSymbol (Index 7)
    features[7] = normalized.includes('~') ? 1 : 0;
    // 9. NumUnderscore (Index 8)
    features[8] = (normalized.match(/_/g) || []).length;
    // 10. NumPercent (Index 9)
    features[9] = (normalized.match(/%/g) || []).length;
    // 11. NumQueryComponents (Index 10)
    features[10] = Array.from(urlObj.searchParams.keys()).length;
    // 12. NumAmpersand (Index 11)
    features[11] = (normalized.match(/&/g) || []).length;
    // 13. NumHash (Index 12)
    features[12] = (normalized.match(/#/g) || []).length;
    // 14. NumNumericChars (Index 13)
    features[13] = (normalized.match(/\d/g) || []).length;
    // 15. NoHttps (Index 14)
    features[14] = normalized.toLowerCase().startsWith('https') ? 0 : 1;
    
    // 16. RandomString (Index 15)
    const randomMatch = /[a-f0-9]{10,}|[a-z0-9]{16,}/i.test(hostname + pathname);
    features[15] = randomMatch ? 1 : 0;

    // 17. IpAddress (Index 16)
    features[16] = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) ? 1 : 0;

    // 18. DomainInSubdomains (Index 17)
    const parts = hostname.split('.');
    const mainDomain = parts.length >= 2 ? parts[parts.length - 2] : '';
    const subdomains = parts.slice(0, parts.length - 2).join('.');
    features[17] = (mainDomain && subdomains.includes(mainDomain)) ? 1 : 0;

    // 19. DomainInPaths (Index 18)
    features[18] = (mainDomain && pathname.includes(mainDomain)) ? 1 : 0;

    // 20. HttpsInHostname (Index 19)
    features[19] = hostname.toLowerCase().includes('https') ? 1 : 0;

    // 21. HostnameLength (Index 20)
    features[20] = hostname.length;

    // 22. PathLength (Index 21)
    features[21] = pathname.length;

    // 23. QueryLength (Index 22)
    features[22] = search.length;

    // 24. DoubleSlashInPath (Index 23)
    features[23] = pathname.includes('//') ? 1 : 0;

    // 25. NumSensitiveWords (Index 24) - COUNT of sensitive keywords
    const sensitivePattern = /secure|account|webscr|login|ebayisapi|signin|banking|confirm|update|verify|paypal|lottery|free|prize|reward|claim|win|hack|password|bank|otp|pin/gi;
    const matches = normalized.match(sensitivePattern);
    features[24] = matches ? matches.length : 0;

    return features;
}

/**
 * Checks a list of URLs for phishing likelihood in parallel with fast DNS check and TLD detection.
 * @param {string[]} urls Array of URLs to check.
 * @returns {Promise<Object[]>} Array of result objects
 */
async function checkPhishing(urls) {
    if (!urls || urls.length === 0) return [];
    
    await initModel();

    // Parallel scanning for all URLs
    return Promise.all(urls.map(async (rawUrl) => {
        let rawNorm = rawUrl;
        if (!/^https?:\/\//i.test(rawNorm)) rawNorm = 'http://' + rawNorm;

        let urlObj;
        try {
            urlObj = new URL(rawNorm);
        } catch (e) {
            return {
                url: rawUrl,
                finalUrl: rawUrl,
                isShortened: false,
                isPhishing: true,
                probability: 1.0,
                percent: '100.00',
                reason: 'Invalid URL Format'
            };
        }

        const hostname = urlObj.hostname.toLowerCase();

        // 1. Whitelist Check First
        const isWhitelisted = whitelistDomains.some(domain => hostname === domain || hostname.endsWith('.' + domain));
        if (isWhitelisted) {
            return {
                url: rawUrl,
                finalUrl: rawUrl,
                isShortened: false,
                isPhishing: false,
                probability: 0,
                percent: '0.00'
            };
        }

        // 2. Suspicious High-Risk TLD Check (Instant Auto-Flag)
        if (isSuspiciousTld(hostname)) {
            const tld = hostname.split('.').pop();
            return {
                url: rawUrl,
                finalUrl: rawUrl,
                isShortened: false,
                isPhishing: true,
                probability: 0.98,
                percent: '98.00',
                reason: `Suspicious High-Risk TLD (.${tld})`
            };
        }

        // 3. Fast DNS Resolution Check First
        const domainExists = await checkDomainDns(hostname);
        if (!domainExists) {
            return {
                url: rawUrl,
                finalUrl: rawUrl,
                isShortened: false,
                isPhishing: true,
                probability: 1.0,
                percent: '100.00',
                reason: 'Unresolved / Fake Domain'
            };
        }

        // 4. Fast Unshorten URL (1.5s max)
        const finalUrl = await unshortenUrl(rawUrl);
        let finalNorm = finalUrl;
        if (!/^https?:\/\//i.test(finalNorm)) finalNorm = 'http://' + finalNorm;

        let finalHost = hostname;
        try { finalHost = new URL(finalNorm).hostname.toLowerCase(); } catch (e) {}

        const isKnownShortener = shortenerDomains.some(d => 
            (hostname === d || hostname.endsWith('.' + d)) || 
            (finalHost === d || finalHost.endsWith('.' + d))
        );
        const isShortened = isKnownShortener || (rawUrl !== finalUrl);

        // Check suspicious TLD on final unshortened URL
        if (isShortened && isSuspiciousTld(finalHost)) {
            const tld = finalHost.split('.').pop();
            return {
                url: rawUrl,
                finalUrl,
                isShortened: true,
                isPhishing: true,
                probability: 0.98,
                percent: '98.00',
                reason: `Unshortened to Suspicious TLD (.${tld})`
            };
        }

        // 5. ML Model Feature Extraction & Inference
        const features = extractFeatures(finalUrl);
        const tensor = new ort.Tensor("float32", features, [1, 25]);

        try {
            const results = await session.run({ inputs: tensor });
            const proba = results["probabilities"].data[1];

            const sensitivePattern = /secure|account|webscr|login|ebayisapi|signin|banking|confirm|update|verify|paypal|lottery|free|prize|reward|claim|win|hack|password|bank|otp|pin/gi;
            const hasSensitiveKeywords = sensitivePattern.test(rawUrl) || sensitivePattern.test(finalUrl);

            const isPhishing = proba >= 0.50 || (proba >= 0.30 && (hasSensitiveKeywords || isShortened)) || (isShortened && hasSensitiveKeywords);

            return {
                url: rawUrl,
                finalUrl,
                isShortened,
                isPhishing,
                probability: proba,
                percent: (proba * 100).toFixed(2)
            };
        } catch (error) {
            console.error(`Error predicting for URL ${rawUrl}:`, error);
            const sensitivePattern = /secure|account|webscr|login|ebayisapi|signin|banking|confirm|update|verify|paypal|lottery|free|prize|reward|claim|win|hack|password|bank|otp|pin/gi;
            const hasSensitiveKeywords = sensitivePattern.test(rawUrl) || sensitivePattern.test(finalUrl);
            const isPhishing = isShortened && hasSensitiveKeywords;

            return {
                url: rawUrl,
                finalUrl,
                isShortened,
                isPhishing,
                probability: isPhishing ? 0.8 : 0,
                percent: isPhishing ? '80.00' : '0.00'
            };
        }
    }));
}

module.exports = {
    checkPhishing,
    unshortenUrl,
    extractFeatures,
    checkDomainDns,
    isSuspiciousTld
};
