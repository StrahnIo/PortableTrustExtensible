#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const { PtxFile, parsePtxFileBuffer, TrustMethod, ProofSystem } = require('portable-trust-extensible');
const nodeCrypto = require('crypto');
const doh = require('dohjs');
const snarkjs = require('snarkjs');
const { utils } = require('ffjavascript');
const metadataParser = require('./metadataParser.js');
const PTXSignals = require('./PTXSignals.js');
const NonceStore = require('./NonceStore.js');

// ============================================================================
//                              LOGGER
// ============================================================================

const colors = {
    reset: "\x1b[0m", bright: "\x1b[1m", dim: "\x1b[2m",
    red: "\x1b[31m", green: "\x1b[32m", yellow: "\x1b[33m",
    blue: "\x1b[34m", magenta: "\x1b[35m", cyan: "\x1b[36m",
    white: "\x1b[37m", bgBlue: "\x1b[44m"
};

const logger = {
    header: (msg) => console.log(`\n${colors.cyan}${"=".repeat(64)}\n${" ".repeat(Math.floor((64 - msg.length) / 2))}${msg.toUpperCase()}\n${"=".repeat(64)}${colors.reset}\n`),
    section: (msg) => console.log(`\n${colors.blue}${"=".repeat(Math.floor((64 - msg.length - 2) / 2))} ${msg.toUpperCase()} ${"=".repeat(Math.ceil((64 - msg.length - 2) / 2))}${colors.reset}\n`),
    info: (msg) => console.log(`${colors.blue}ℹ${colors.reset}  ${msg}`),
    error: (msg) => console.log(`${colors.red}✖  [ERROR] ${msg}${colors.reset}`),
    success: (msg) => console.log(`${colors.green}✔  ${msg}${colors.reset}`),
    warning: (msg) => console.log(`${colors.yellow}⚠  ${msg}${colors.reset}`),
    detail: (key, val) => console.log(`   ${colors.dim}•${colors.reset} ${key}: ${colors.bright}${val}${colors.reset}`)
};

// ============================================================================
//                           PTX VERIFIER
// ============================================================================

class PTXVerifier {
    constructor(options = {}) {
        this.options = options;
        this.verbose = options.verbose || false;
        this.errors = [];
        this.errorFields = new Set();
    }

    // Verbose logging helper
    log(msg) { if (this.verbose) logger.info(msg); }
    logDetail(key, val) { if (this.verbose) logger.detail(key, val); }

    // Single responsibility: Hash computation
    sha256(str) {
        return nodeCrypto.createHash('sha256').update(str).digest('hex');
    }

    // Single responsibility: Base27 encoding
    base27(hex) {
        const ALPHABET = "abcdefghijklmnopqrstuvwxyz-";
        let n = BigInt('0x' + hex), result = [];
        while (n > 0n) { result.push(ALPHABET[Number(n % 27n)]); n /= 27n; }
        return result.reverse().join('');
    }

    // Single responsibility: Load PTX file
    async loadPTX(filePath) {
        const absPath = path.resolve(filePath);
        if (!fs.existsSync(absPath)) return { error: "File not found" };

        const payload = parsePtxFileBuffer(fs.readFileSync(absPath));
        return { ptx: PtxFile.deserializeBinary(payload), path: absPath };
    }

    // Single responsibility: Parse metadata
    parseMetadata(ptx) {
        try {
            return { metadata: JSON.parse(ptx.getSignedMetadata()), raw: ptx.getSignedMetadata() };
        } catch { return { error: "Invalid JSON metadata" }; }
    }

    // Single responsibility: Validate timestamps
    validateTimestamps(metadata) {
        const now = Math.floor(Date.now() / 1000);
        const purpose = metadata?.purpose;
        if (!purpose) return { valid: true };

        const errors = [];
        if (purpose.creationTimestamp) {
            const date = new Date(purpose.creationTimestamp * 1000);
            this.logDetail("Created", `${date.toISOString()} ${now >= purpose.creationTimestamp ? colors.green + "[VALID]" : colors.red + "[NOT YET VALID]"}${colors.reset}`);
            if (now < purpose.creationTimestamp) errors.push("Proof not yet valid (future creation date)");
        }
        if (purpose.expirationTimestamp) {
            const date = new Date(purpose.expirationTimestamp * 1000);
            this.logDetail("Expires", `${date.toISOString()} ${now <= purpose.expirationTimestamp ? colors.green + "[VALID]" : colors.red + "[EXPIRED]"}${colors.reset}`);
            if (now > purpose.expirationTimestamp) errors.push("Proof has expired");
        }
        return { valid: errors.length === 0, errors };
    }

    // Single responsibility: Validate scope
    validateScope(metadata, intended) {
        if (!intended?.length || !metadata?.purpose?.scope) return { valid: true };
        const allowed = metadata.purpose.scope.split(',').map(s => s.trim());
        const valid = intended.every(s => allowed.includes(s));
        this.logDetail("Intended Scope", intended.join(', '));
        this.logDetail("Proof Allows", allowed.join(', '));
        return { valid, allowed, intended };
    }

    // Single responsibility: Wildcard FQDN matching
    // *.harvard.edu matches: harvard.edu, hms.harvard.edu
    // *.harvard.edu does NOT match: hmx.hms.harvard.edu (too deep)
    matchWildcard(pattern, value) {
        if (pattern === value) return true;

        if (pattern.startsWith('*.')) {
            const baseDomain = pattern.slice(2); // Remove "*."

            // Exact base domain match (*.harvard.edu matches harvard.edu)
            if (value === baseDomain) return true;

            // One-level subdomain match (*.harvard.edu matches hms.harvard.edu)
            // Count dots: pattern has N dots, value should have exactly N dots (one subdomain)
            const patternDots = (baseDomain.match(/\./g) || []).length;
            const valueDots = (value.match(/\./g) || []).length;

            // Value should have exactly one more dot than base domain (single subdomain level)
            if (valueDots === patternDots + 1 && value.endsWith('.' + baseDomain)) {
                return true;
            }

            return false;
        }

        return false;
    }

    // Single responsibility: Validate audience with wildcard support
    validateAudience(metadata, intended) {
        if (!intended?.length || !metadata?.purpose?.audience) return { valid: true };
        const allowed = metadata.purpose.audience.split(',').map(s => s.trim());

        // Each intended audience must match at least one allowed pattern
        const valid = intended.every(intendedDomain =>
            allowed.some(pattern => this.matchWildcard(pattern, intendedDomain))
        );

        return { valid, allowed, intended };
    }

    // Single responsibility: Check nonce replay
    async checkNonce(metadata, redisUrl) {
        if (!redisUrl || !metadata?.purpose?.nonce) return { valid: true, skipped: !redisUrl };

        const store = new NonceStore();
        try {
            await store.connect(redisUrl);
            const expiry = metadata.purpose.expirationTimestamp || Math.floor(Date.now() / 1000) + 2592000;
            const isNew = await store.checkAndSetNonce(metadata.purpose.nonce, expiry);
            await store.disconnect();
            return { valid: isNew, nonce: metadata.purpose.nonce, replay: !isNew };
        } catch (e) {
            await store.disconnect().catch(() => { });
            return { valid: false, error: e.message };
        }
    }

    // Single responsibility: Verify DNS anchor
    async verifyDNS(ptx, publicSignals, metadataRaw) {
        const anchor = ptx.getDohDetails();
        if (!anchor) return { valid: false, error: "No DNS anchor" };

        const domain = anchor.getDomainName();
        const commitment = BigInt(publicSignals[1]);
        const hash = this.sha256(utils.leInt2Buff(commitment, 32));
        const hostname = `x${this.base27(hash)}x.${domain}`;
        const expected = this.sha256(metadataRaw);

        this.logDetail("Anchor Domain", domain);
        this.logDetail("Query Hostname", hostname);
        this.logDetail("Expected TXT", expected);

        try {
            const resolver = new doh.DohResolver('https://cloudflare-dns.com/dns-query');
            const response = await resolver.query(hostname, 'TXT');
            const found = response.answers?.some(a =>
                a.type === 'TXT' && String(a.data).includes(expected)
            );
            return { valid: found, domain, hostname, expected };
        } catch (e) {
            return { valid: false, error: e.message };
        }
    }

    // Single responsibility: Verify ZK proof
    async verifyProof(ptx, metadata, metadataRaw) {
        const proof = ptx.getProof();
        if (!proof || proof.getProofSystem() !== ProofSystem.GROTH16) {
            return { valid: true, skipped: true };
        }

        const proofData = JSON.parse(new TextDecoder().decode(proof.getProofData()));
        const { publicSignals } = proofData;

        const domain = ptx.getDohDetails()?.getDomainName() || "";
        const signals = new PTXSignals(domain, metadataRaw, ptx.getTrustMethod());
        const derived = await signals.deriveSignals(publicSignals);
        const semantic = signals.verifyAgainstProof(publicSignals);

        this.logDetail("Proof System", "GROTH16");
        this.logDetail("FQDN Hash", semantic.fqdnHash ? `${colors.green}PASS${colors.reset}` : `${colors.red}FAIL${colors.reset}`);
        this.logDetail("Meta Hash P1", semantic.metadataPart1 ? `${colors.green}PASS${colors.reset}` : `${colors.red}FAIL${colors.reset}`);
        this.logDetail("Meta Hash P2", semantic.metadataPart2 ? `${colors.green}PASS${colors.reset}` : `${colors.red}FAIL${colors.reset}`);
        this.logDetail("Trust Method", semantic.trustMethod ? `${colors.green}PASS${colors.reset}` : `${colors.red}FAIL${colors.reset}`);

        if (!semantic.allValid) return { valid: false, semantic: false };

        const vKeyPath = path.join(process.cwd(), 'verification_key.json');
        if (!fs.existsSync(vKeyPath)) return { valid: false, error: "No verification key" };

        const vKey = JSON.parse(fs.readFileSync(vKeyPath, 'utf8'));

        const startTime = performance.now();
        const valid = await snarkjs.groth16.verify(vKey, derived, proofData.proof);
        const proofTime = performance.now() - startTime;

        this.logDetail("Proof Time", `${proofTime.toFixed(2)}ms`);

        return { valid, semantic: semantic.allValid, publicSignals, proofTime };
    }

    // Main verification flow
    async verify(filePath) {
        logger.header("PTX Verification Tool");
        logger.info(`Reading: ${filePath}`);

        // 1. Load file
        const { ptx, error: loadError } = await this.loadPTX(filePath);
        if (loadError) { logger.error(loadError); return { success: false, error: loadError }; }

        // 2. Parse metadata
        logger.section("1. PTX Header");
        const { metadata, raw, error: parseError } = this.parseMetadata(ptx);
        if (parseError) { logger.error(parseError); return { success: false, error: parseError }; }

        logger.success("Header validated");
        logger.detail("Trust Method", ptx.getTrustMethod() === TrustMethod.DOH ? "DOH" : "GIST");

        // 3. Validate timestamps
        const timestamps = this.validateTimestamps(metadata);
        if (!timestamps.valid) {
            timestamps.errors.forEach(e => { logger.error(e); this.errors.push(e); });
            if (this.options.strictMode) return { success: false, errors: this.errors };
        }

        // 4. Validate scope
        if (this.options.intendedScope?.length) {
            const scope = this.validateScope(metadata, this.options.intendedScope);
            logger.detail("Scope", scope.valid ? `${colors.green}PASS${colors.reset}` : `${colors.red}FAIL${colors.reset}`);
            if (!scope.valid) { this.errors.push("Scope mismatch"); this.errorFields.add('scope'); }
        }

        // 5. Validate audience
        if (this.options.intendedAudience?.length) {
            const audience = this.validateAudience(metadata, this.options.intendedAudience);
            logger.detail("Audience", audience.valid ? `${colors.green}PASS${colors.reset}` : `${colors.red}FAIL${colors.reset}`);
            if (!audience.valid) { this.errors.push("Audience mismatch"); this.errorFields.add('audience'); }
        }

        // 6. Check nonce
        if (this.options.redisUrl) {
            logger.section("Nonce Check");
            const nonce = await this.checkNonce(metadata, this.options.redisUrl);
            if (nonce.error) { logger.error(nonce.error); return { success: false, error: nonce.error }; }
            if (nonce.replay) { logger.error("Replay attack detected"); return { success: false, error: "Replay" }; }
            if (!nonce.skipped) logger.success("Nonce valid");
        }

        // 7. Extract proof
        logger.section("2. Proof Extraction");
        if (!ptx.hasProof()) { logger.error("No proof"); return { success: false, error: "No proof" }; }
        const proofData = JSON.parse(new TextDecoder().decode(ptx.getProof().getProofData()));
        logger.success("Proof extracted");

        // 8. Verify DNS
        logger.section("3. DNS Anchor");
        const dns = await this.verifyDNS(ptx, proofData.publicSignals, raw);
        if (dns.valid) logger.success("DNS anchor verified");
        else logger.error(dns.error || "DNS verification failed");

        // 9. Verify ZK proof
        logger.section("4. ZK-SNARK");
        const zk = await this.verifyProof(ptx, metadata, raw);
        if (zk.skipped) logger.info("Skipped (not Groth16)");
        else if (zk.valid) logger.success("Proof valid");
        else { logger.error("Proof invalid"); return { success: false, error: "Invalid proof" }; }

        // 10. Display report
        metadataParser.humanParseMetadata(metadata, console.log, this.errors, this.errorFields);

        const success = dns.valid && (zk.valid || zk.skipped) && this.errors.length === 0;
        if (success) {
            logger.header("Verification Successful");
            console.log(`\n${colors.bgBlue}${colors.white}   ALL CHECKS PASSED   ${colors.reset}\n`);
        }

        return { success, errors: this.errors, dns, zk };
    }
}

// ============================================================================
//                              CLI
// ============================================================================

function parseArgs() {
    const args = process.argv.slice(2);
    const opts = { filePath: null, intendedScope: [], intendedAudience: [], strictMode: false, redisUrl: null, verbose: false, timeDev: false, timeSkipDev: false };

    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--intended-scope') opts.intendedScope = args[++i]?.split(',').map(s => s.trim()) || [];
        else if (args[i] === '--intended-audience') opts.intendedAudience = args[++i]?.split(',').map(s => s.trim()) || [];
        else if (args[i] === '--strict') opts.strictMode = true;
        else if (args[i] === '--redis-url') opts.redisUrl = args[++i];
        else if (args[i] === '-v' || args[i] === '--verbose') opts.verbose = true;
        else if (args[i] === '--time-dev') opts.timeDev = true;
        else if (args[i] === '--time-skip-dev') opts.timeSkipDev = true;
        else if (!args[i].startsWith('-')) opts.filePath = args[i];
    }
    return opts;
}

async function main() {
    const opts = parseArgs();
    if (!opts.filePath) {
        logger.error("Usage: verify.js <file.ptx> [-v] [--intended-scope x,y] [--intended-audience a,b] [--strict] [--redis-url url] [--time-dev] [--time-skip-dev]");
        process.exit(1);
    }

    // Time-skip-dev: skip all semantic checks, just measure proof time
    if (opts.timeSkipDev) {
        const payload = parsePtxFileBuffer(fs.readFileSync(path.resolve(opts.filePath)));
        const ptx = PtxFile.deserializeBinary(payload);
        const proofData = JSON.parse(new TextDecoder().decode(ptx.getProof().getProofData()));
        const domain = ptx.getDohDetails()?.getDomainName() || "";
        const signals = new PTXSignals(domain, ptx.getSignedMetadata(), ptx.getTrustMethod());
        const derived = await signals.deriveSignals(proofData.publicSignals);
        const vKey = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'verification_key.json'), 'utf8'));

        const start = performance.now();
        const valid = await snarkjs.groth16.verify(vKey, derived, proofData.proof);
        const time = performance.now() - start;

        console.log(`${time.toFixed(2)}`);
        console.log(valid ? '1' : '0');
        process.exit(valid ? 0 : 1);
    }

    const verifier = new PTXVerifier(opts);
    const result = await verifier.verify(opts.filePath);

    // Time-dev: just output time and valid/invalid
    if (opts.timeDev && result.zk?.proofTime) {
        console.log(`${result.zk.proofTime.toFixed(2)}`);
        console.log(result.success ? '1' : '0');
    }

    process.exit(result.success ? 0 : 1);
}

module.exports = { PTXVerifier };

// Only run CLI when executed directly
if (require.main === module) {
    main();
}
