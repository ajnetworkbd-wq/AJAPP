# AJNetwork (সার্ভার + Android অ্যাপ)

## ১. সার্ভার চালানো (VPS / Raspberry Pi / কম্পিউটার)
    cd server && npm install
    export AJ_SECRET=$(openssl rand -hex 32)   # একবার বানান, ব্যাকআপ রাখুন। হারালে সেভ করা পাসওয়ার্ড খোলা যাবে না
    npm start                                   # http://সার্ভার-ঠিকানা:3000
HTTPS (nginx/Caddy) এর পেছনে চালান, তখন NODE_ENV=production দিন। OLT/MikroTik এর IP সার্ভার থেকে পৌঁছাতে হবে (লোকাল নেটওয়ার্ক বা VPN)।

## ২. GitHub থেকে APK বানানো
1. এই ফোল্ডার GitHub রিপোজিটরিতে আপলোড করুন (`.github` ফোল্ডারসহ)।
2. Settings → Secrets and variables → Actions → **Variables** → নতুন variable `AJ_SERVER_URL` = আপনার সার্ভারের ঠিকানা (যেমন `https://olt.example.com`)।
3. Actions ট্যাব → **Build Android APK** → Run workflow। শেষে Artifacts থেকে `AJNetwork-apk` নামান, ফোনে ইনস্টল করুন।
APK শুধু আপনার সার্ভার খোলে; সব ডেটা ও লজিক সার্ভারে থাকে।

## ৩. টেস্ট
`cd server && npm test` (সিমুলেটেড SNMP) এবং `node ui-test.js` (ইন্টারফেস)। এগুলো আসল OLT নয়।
