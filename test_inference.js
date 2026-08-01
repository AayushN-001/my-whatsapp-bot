const { checkPhishing } = require('./inference.js');

async function runTests() {
    console.log("🔍 Running Phishing Link Detection Tests...\n");

    const testUrls = [
        "https://google.com",
        "https://github.com",
        "http://free-lottery-winner-login-verify-account.top/secure/banking",
        "bit.ly/3xYz123",
        "scam-verify-user-pass-reset.site/login?ref=123"
    ];

    const results = await checkPhishing(testUrls);

    results.forEach((res, i) => {
        console.log(`Test ${i + 1}:`);
        console.log(`  Original URL : ${res.url}`);
        console.log(`  Final URL    : ${res.finalUrl} ${res.isShortened ? '(Unshortened)' : ''}`);
        console.log(`  Phishing Risk: ${res.isPhishing ? '🚨 HIGH RISK PHISHING' : '✅ SAFE'}`);
        console.log(`  Probability  : ${res.percent}%`);
        console.log("---------------------------------------------------");
    });
}

runTests();
