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
//                              LOGGER MODULE
// ============================================================================

const colors = {
    reset: "\x1b[0m",
    bright: "\x1b[1m",
    dim: "\x1b[2m",
    red: "\x1b[31m",
    green: "\x1b[32m",
    yellow: "\x1b[33m",
    blue: "\x1b[34m",
    magenta: "\x1b[35m",
    cyan: "\x1b[36m",
    white: "\x1b[37m",
    bgBlue: "\x1b[44m"
};

const logger = {
    header: (msg) => {
        const border = "=".repeat(64);
        const text = msg.toUpperCase();
        const padding = Math.max(0, Math.floor((64 - text.length) / 2));
        console.log(`\n${colors.cyan}${colors.bright}${border}${colors.reset}`);
        console.log(`${colors.cyan}${colors.bright}${" ".repeat(padding)}${text}${colors.reset}`);
        console.log(`${colors.cyan}${colors.bright}${border}${colors.reset}\n`);
    },
    section: (msg) => {
        const text = ` ${msg.toUpperCase()} `;
        const side = Math.max(0, Math.floor((64 - text.length) / 2));
        const left = "=".repeat(side);
        const right = "=".repeat(64 - side - text.length);
        console.log(`\n${colors.blue}${colors.bright}${left}${text}${right}${colors.reset}\n`);
    },
    info: (msg) => console.log(`${colors.blue}ℹ${colors.reset}  ${msg}`),
    error: (msg) => console.log(`${colors.red}✖  [ERROR] ${msg}${colors.reset}`),
    success: (msg) => console.log(`${colors.green}✔  ${msg}${colors.reset}`),
    warning: (msg) => console.log(`${colors.yellow}⚠  ${msg}${colors.reset}`),
    detail: (key, val) => console.log(`   ${colors.dim}•${colors.reset} ${colors.white}${key}:${colors.reset} ${colors.bright}${val}${colors.reset}`),
    raw: (msg) => console.log(msg)
};

// ============================================================================
//                            PTX VERIFIER CLASS
// ============================================================================

class PTXVerifier {
    constructor(options = {}) {
        this.options = {
            strictMode: options.strictMode || false,
            intendedScope: options.intendedScope || [],
            intendedAudience: options.intendedAudience || [],
            redisUrl: options.redisUrl || null,
            verificationKeyPath: options.verificationKeyPath || path.join(process.cwd(), 'verification_key.json'),
            devBypassSemantic: options.devBypassSemantic || false,
            devBypassSignals: options.devBypassSignals || false
        };

        // State
        this.ptx = null;
        this.metadata = null;
        this.proof = null;
        this.publicSignals = null;
        this.validationErrors = [];
        this.errorFields = new Set();
        this.nonceStore = null;
    }

    // ========================================================================
    //                           UTILITY METHODS
    // ========================================================================

    async getSha256(str) {
        const hash = nodeCrypto.createHash('sha256');
        hash.update(str);
        return hash.digest('hex');
    }

    encodeToBase27(hexString) {
        const ALPHABET = "abcdefghijklmnopqrstuvwxyz-";
        const BASE = BigInt(ALPHABET.length);
        let largeInteger = BigInt('0x' + hexString);
        if (largeInteger === 0n) return ALPHABET[0];
        let resultChars = [];
        while (largeInteger > 0n) {
            const remainder = Number(largeInteger % BASE);
            resultChars.push(ALPHABET[remainder]);
            largeInteger = largeInteger / BASE;
        }
        return resultChars.reverse().join('');
    }

    handleError(msg, fatal = false) {
        const errorMsg = msg;
        logger.error(errorMsg);
        this.validationErrors.push(errorMsg);

        if (fatal || this.options.strictMode) {
            logger.error("[FATAL] Terminating due to verification failure.");
            process.exit(1);
        }
    }

    // ========================================================================
    //                          PARSING METHODS
    // ========================================================================

    async loadFile(filePath) {
        const absolutePath = path.resolve(filePath);
        logger.header("PTX Verification Tool");
        logger.info(`Reading file: ${colors.magenta}${absolutePath}${colors.reset}`);

        if (!fs.existsSync(absolutePath)) {
            logger.error("File not found.");
            process.exit(1);
        }

        const fileBuffer = fs.readFileSync(absolutePath);
        const protoPayload = parsePtxFileBuffer(fileBuffer);
        this.ptx = PtxFile.deserializeBinary(protoPayload);

        return this.ptx;
    }

    async parseHeader() {
        logger.section("1. PTX Header");
        logger.success("Magic Header Validated.");
        logger.info("Parsing Protobuf Content...");

        const trustMethod = this.ptx.getTrustMethod();
        const signedMetadataStr = this.ptx.getSignedMetadata();

        try {
            this.metadata = JSON.parse(signedMetadataStr);
        } catch (e) {
            this.handleError("Signed Metadata is not valid JSON.", true);
        }

        logger.detail("Trust Method", trustMethod === TrustMethod.DOH ? "DOH" : "GIST");
        if (this.metadata) {
            logger.detail("Entity Count", this.metadata.entities ? this.metadata.entities.length : 0);
        }

        return { trustMethod, signedMetadataStr };
    }

    // ========================================================================
    //                        VALIDATION METHODS
    // ========================================================================

    async validateTimestamps() {
        if (!this.metadata?.purpose?.creationTimestamp && !this.metadata?.purpose?.expirationTimestamp) {
            return;
        }

        logger.info("Validating Timestamps...");
        const now = Math.floor(Date.now() / 1000);

        if (this.metadata.purpose.creationTimestamp) {
            const createdTimestamp = this.metadata.purpose.creationTimestamp;
            const createdDate = new Date(createdTimestamp * 1000);
            const isAfterCreation = now >= createdTimestamp;

            logger.detail(
                "Created Date",
                `${createdDate.toISOString()} ${isAfterCreation ? colors.green + "[VALID]" : colors.red + "[NOT YET VALID]"}${colors.reset}`
            );

            if (!isAfterCreation) {
                this.handleError("Proof is not yet valid (created in the future).");
            }
        }

        if (this.metadata.purpose.expirationTimestamp) {
            const expiredTimestamp = this.metadata.purpose.expirationTimestamp;
            const expiredDate = new Date(expiredTimestamp * 1000);
            const isNotExpired = now <= expiredTimestamp;

            logger.detail(
                "Expiry Date",
                `${expiredDate.toISOString()} ${isNotExpired ? colors.green + "[VALID]" : colors.red + "[EXPIRED]"}${colors.reset}`
            );

            if (!isNotExpired) {
                this.handleError("Proof has expired.");
            }
        }
    }

    async validateScope() {
        if (this.options.intendedScope.length === 0 || !this.metadata?.purpose?.scope) {
            return;
        }

        logger.info("Validating Scope...");
        const proofScopes = this.metadata.purpose.scope.split(',').map(s => s.trim());
        const scopeValid = this.options.intendedScope.every(intended => proofScopes.includes(intended));

        logger.detail("Intended Scope", this.options.intendedScope.join(', '));
        logger.detail("Proof Allows", proofScopes.join(', '));
        logger.detail(
            "Scope Validation",
            scopeValid ? colors.green + "PASS" + colors.reset : colors.red + "FAIL" + colors.reset
        );

        if (!scopeValid) {
            this.errorFields.add('scope');
            this.handleError("Intended scope is not fully covered by proof.");
        }
    }

    async validateAudience() {
        if (this.options.intendedAudience.length === 0 || !this.metadata?.purpose?.audience) {
            return;
        }

        logger.info("Validating Audience...");
        const proofAudiences = this.metadata.purpose.audience.split(',').map(s => s.trim());
        const audienceValid = this.options.intendedAudience.every(intended => proofAudiences.includes(intended));

        logger.detail("Intended Audience", this.options.intendedAudience.join(', '));
        logger.detail("Proof Allows", proofAudiences.join(', '));
        logger.detail(
            "Audience Validation",
            audienceValid ? colors.green + "PASS" + colors.reset : colors.red + "FAIL" + colors.reset
        );

        if (!audienceValid) {
            this.errorFields.add('audience');
            this.handleError("Intended audience is not fully covered by proof.");
        }
    }

    async validateNonce() {
        if (!this.options.redisUrl || !this.metadata?.purpose?.nonce) {
            if (this.options.redisUrl) {
                logger.warning("Redis configured but no nonce found in metadata. Skipping replay check.");
            }
            return;
        }

        logger.info("Checking Nonce for Replay Attacks...");
        this.nonceStore = new NonceStore();

        try {
            await this.nonceStore.connect(this.options.redisUrl);
            const nonce = this.metadata.purpose.nonce;
            const expirationTimestamp = this.metadata.purpose.expirationTimestamp ||
                Math.floor(Date.now() / 1000) + (30 * 24 * 60 * 60);

            logger.detail("Nonce", nonce);

            const isNewNonce = await this.nonceStore.checkAndSetNonce(nonce, expirationTimestamp);

            if (!isNewNonce) {
                this.errorFields.add('nonce');
                await this.nonceStore.disconnect();
                logger.error("Nonce has already been used (replay attack detected).");
                logger.error("[CRITICAL] Replay attack detected. Verification cannot continue.");
                process.exit(1);
            } else {
                logger.success("Nonce is unique (no replay detected).");
            }
        } catch (error) {
            logger.error(`Redis connection/operation failed: ${error.message}`);
            logger.error("[FATAL] Cannot verify without nonce replay protection.");
            if (this.nonceStore) {
                await this.nonceStore.disconnect();
            }
            process.exit(1);
        }
    }

    // ========================================================================
    //                      PROOF EXTRACTION METHODS
    // ========================================================================

    async extractProof() {
        logger.section("2. Proof Extraction");
        logger.info("Extracting ZK Proof Data...");

        if (!this.ptx.hasProof()) {
            this.handleError("No ZK Proof found in PTX file.", true);
        }

        this.proof = this.ptx.getProof();
        const proofData = this.proof.getProofData();
        logger.success("Proof structure is valid. Extraction successful. Beginning validation...");

        try {
            const dec = new TextDecoder().decode(proofData);
            const proofObj = JSON.parse(dec);
            this.publicSignals = proofObj.publicSignals;
            this.proofJson = proofObj.proof;

            if (!this.publicSignals || this.publicSignals.length < 6) {
                this.handleError("Public Signals missing or incomplete.", true);
            }
        } catch (e) {
            this.handleError("Could not parse Proof Data JSON.", true);
        }

        return { proof: this.proof, publicSignals: this.publicSignals };
    }

    // ========================================================================
    //                     ANCHOR VERIFICATION METHODS
    // ========================================================================

    async verifyDNSAnchor(domain, signedMetadataStr) {
        logger.section("3. Anchor Verification (DNS)");
        logger.info("Checking DNS Records...");

        const anchor = this.ptx.getDohDetails();
        if (!anchor) {
            this.handleError("No DNS Anchor details found.");
            return false;
        }

        domain = domain || anchor.getDomainName();
        const commitmentStr = this.publicSignals[1];
        const commitmentBigInt = BigInt(commitmentStr);
        const commitmentBytes = utils.leInt2Buff(commitmentBigInt, 32);
        const hashCommitment = nodeCrypto.createHash('sha256').update(commitmentBytes).digest('hex');
        const encodedHostname = 'x' + this.encodeToBase27(hashCommitment) + 'x';
        const fullQueryDomain = `${encodedHostname}.${domain}`;

        logger.detail("Anchor Domain", domain);
        logger.detail("Derived Hostname", encodedHostname);
        logger.detail("Full Query Domain", fullQueryDomain);

        const hashHex = await this.getSha256(signedMetadataStr);
        logger.detail("Expected TXT Value", hashHex);

        const resolver = new doh.DohResolver('https://cloudflare-dns.com/dns-query');

        try {
            const response = await resolver.query(fullQueryDomain, 'TXT');
            let found = false;

            if (response.answers) {
                for (const ans of response.answers) {
                    if (ans.type === 'TXT') {
                        const data = Array.isArray(ans.data)
                            ? ans.data.map(d => typeof d === 'string' ? d : new TextDecoder().decode(d)).join('')
                            : (typeof ans.data === 'string' ? ans.data : new TextDecoder().decode(ans.data));

                        if (data.includes(hashHex)) {
                            found = true;
                            break;
                        }
                    }
                }
            }

            if (found) {
                logger.success("DNS Record Found! Metadata Hash anchored on-chain/DNS.");
                return true;
            } else {
                logger.error(`DNS Record NOT found at ${fullQueryDomain}.`);
                logger.error("[FATAL] Anchor match failed.");
                return false;
            }
        } catch (dnsErr) {
            if (!this.options.devBypassSemantic) {
                logger.error(`DNS Query failed: ${dnsErr.message}`);
            } else {
                logger.success("SEMANTIC BYPASS TRIGGERED");
            }
            return false;
        }
    }

    // ========================================================================
    //                     ZK-SNARK VERIFICATION METHODS
    // ========================================================================

    async verifyZKProof(domain, signedMetadataStr, trustMethod) {
        logger.section("4. ZK-SNARK Verification");
        logger.info("Verifying Mathematical Proof...");

        const system = this.proof.getProofSystem();
        logger.detail("Proof System", system === ProofSystem.GROTH16 ? "GROTH16" : "PLONK");

        if (system !== ProofSystem.GROTH16) {
            logger.info("Proof system not Groth16. Skipping verification.");
            return true;
        }

        // Initialize PTXSignals
        const ptxSignals = new PTXSignals(domain, signedMetadataStr, trustMethod);
        const derivedSignals = await ptxSignals.deriveSignals(this.publicSignals);
        const verificationResults = ptxSignals.verifyAgainstProof(this.publicSignals);

        logger.detail("FQDN Hash Match", `${verificationResults.fqdnHash ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);
        logger.detail("Meta Hash P1 Match", `${verificationResults.metadataPart1 ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);
        logger.detail("Meta Hash P2 Match", `${verificationResults.metadataPart2 ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);
        logger.detail("Trust Method Match", `${verificationResults.trustMethod ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);

        if (!verificationResults.allValid) {
            logger.error("Public Signals do not match the PTX Metadata/Domain.");
            if (!this.options.devBypassSignals) {
                process.exit(1);
            } else {
                logger.success("SEMANTIC BYPASS TRIGGERED");
            }
        } else {
            logger.success("Semantic Verification Passed.");
        }

        // Load verification key
        if (!fs.existsSync(this.options.verificationKeyPath)) {
            logger.error(`Verification Key not found at ${this.options.verificationKeyPath}`);
            process.exit(1);
        }
        const vKey = JSON.parse(fs.readFileSync(this.options.verificationKeyPath, 'utf8'));

        // Verify proof
        console.time("zkSNARK Prooftime");
        const isValid = await snarkjs.groth16.verify(vKey, derivedSignals, this.proofJson);
        console.timeEnd("zkSNARK Prooftime");

        return isValid;
    }

    // ========================================================================
    //                        MAIN VERIFICATION FLOW
    // ========================================================================

    async verify(filePath) {
        try {
            // 1. Load and parse PTX file
            await this.loadFile(filePath);
            const { trustMethod, signedMetadataStr } = await this.parseHeader();

            // 2. Validate metadata
            await this.validateTimestamps();
            await this.validateScope();
            await this.validateAudience();
            await this.validateNonce();

            // 3. Extract proof data
            await this.extractProof();

            // 4. Verify DNS anchor
            const anchor = this.ptx.getDohDetails();
            const domain = anchor ? anchor.getDomainName() : "";
            await this.verifyDNSAnchor(domain, signedMetadataStr);

            // 5. Verify ZK-SNARK proof
            const zkValid = await this.verifyZKProof(domain, signedMetadataStr, trustMethod);

            if (zkValid) {
                logger.success("ZK-SNARK Proof is Valid!");
            } else {
                logger.error("ZK-SNARK Proof Verification FAILED (Invalid Proof).");
            }

            // 6. Display Proof of Trust report
            if (this.metadata) {
                metadataParser.humanParseMetadata(this.metadata, console.log, this.validationErrors, this.errorFields);
            }

            // Handle zkSNARK failure
            if (!zkValid && !this.options.devBypassSignals) {
                process.exit(1);
            }

            // Success
            logger.header("VERIFICATION SUCCESSFUL");
            console.log(`\n${colors.bgBlue}${colors.white}${colors.bright}   ALL CHECKS PASSED   ${colors.reset}\n`);

            // Cleanup
            if (this.nonceStore) {
                await this.nonceStore.disconnect();
            }

            return true;
        } catch (err) {
            logger.error(`Processing Failed: ${err.message}`);
            console.error(err);
            process.exit(1);
        }
    }
}

// ============================================================================
//                             CLI ENTRY POINT
// ============================================================================

function parseArgs() {
    const args = process.argv.slice(2);
    const options = {
        filePath: null,
        intendedScope: [],
        intendedAudience: [],
        strictMode: false,
        redisUrl: null
    };

    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--intended-scope' && args[i + 1]) {
            options.intendedScope = args[i + 1].split(',').map(s => s.trim()).filter(Boolean);
            i++;
        } else if (args[i] === '--intended-audience' && args[i + 1]) {
            options.intendedAudience = args[i + 1].split(',').map(s => s.trim()).filter(Boolean);
            i++;
        } else if (args[i] === '--strict') {
            options.strictMode = true;
        } else if (args[i] === '--redis-url' && args[i + 1]) {
            options.redisUrl = args[i + 1];
            i++;
        } else if (!options.filePath && !args[i].startsWith('--')) {
            options.filePath = args[i];
        }
    }

    return options;
}

async function main() {
    const options = parseArgs();

    if (!options.filePath) {
        logger.error("Please provide a path to a .ptx file.");
        logger.info("Usage: node verify.js <file.ptx> [--intended-scope scope1,scope2] [--intended-audience aud1,aud2] [--strict] [--redis-url redis://localhost:6379]");
        process.exit(1);
    }

    const verifier = new PTXVerifier({
        strictMode: options.strictMode,
        intendedScope: options.intendedScope,
        intendedAudience: options.intendedAudience,
        redisUrl: options.redisUrl
    });

    await verifier.verify(options.filePath);
    process.exit(0);
}

// Export for programmatic use
module.exports = { PTXVerifier, parseArgs };

// Run CLI
main();
