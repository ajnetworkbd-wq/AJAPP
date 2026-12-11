# AJNetwork server
    cp .env.example .env   # set AJ_SECRET, then: export $(grep -v '^#' .env | cut -d' ' -f1 | xargs)
    npm install && npm start     # http://localhost:3000, create an ISP account, add an OLT
    npm test                     # local simulated-SNMP test (not a real-device test)
Vendor OIDs are NOT bundled (unverified OIDs would produce wrong data). Per OLT, paste the OIDs from your vendor MIB into Advanced JSON (see placeholder in the form). Anything not configured shows as "unavailable".
Put it behind HTTPS (nginx/Caddy). Back up AJ_SECRET: without it saved credentials cannot be decrypted.
