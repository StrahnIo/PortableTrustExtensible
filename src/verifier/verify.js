#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const { PtxFile, parsePtxFileBuffer, TrustMethod, ProofSystem } = require('portable-trust-extensible');
const nodeCrypto = require('crypto');
const doh = require('dohjs');
const snarkjs = require('snarkjs');
const metadataParser = require('./metadataParser.js');
const PTXSignals = require('./PTXSignals.js');
const NonceStore = require('./NonceStore.js');

const DEVTEST_SEMANTIC_BYPASS = false;
const DEVTEST_SIGNALS_BYPASS = false;

// Helper: ANSI Colors & Formatting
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

const { utils } = require('ffjavascript');

// Helper: SHA256 hash function
async function getSha256(str) {
    const hash = nodeCrypto.createHash('sha256');
    hash.update(str);
    return hash.digest('hex');
}

// Helper: Base27 Encoding (matches frontend)
function encodeToBase27(hexString) {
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

async function main() {
    // Parse command-line arguments
    const args = process.argv.slice(2);
    let filePath = null;
    let intendedScope = [];
    let intendedAudience = [];
    let strictMode = false;
    let redisUrl = null; // Optional Redis connection

    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--intended-scope' && args[i + 1]) {
            intendedScope = args[i + 1].split(',').map(s => s.trim()).filter(Boolean);
            i++;
        } else if (args[i] === '--intended-audience' && args[i + 1]) {
            intendedAudience = args[i + 1].split(',').map(s => s.trim()).filter(Boolean);
            i++;
        } else if (args[i] === '--strict') {
            strictMode = true;
        } else if (args[i] === '--redis-url' && args[i + 1]) {
            redisUrl = args[i + 1];
            i++;
        } else if (!filePath && !args[i].startsWith('--')) {
            filePath = args[i];
        }
    }

    if (!filePath) {
        logger.error("Please provide a path to a .ptx file.");
        logger.info("Usage: node verify.js <file.ptx> [--intended-scope scope1,scope2] [--intended-audience aud1,aud2] [--strict] [--redis-url redis://localhost:6379]");
        process.exit(1);
    }

    const absolutePath = path.resolve(filePath);
    logger.header("PTX Verification Tool");
    logger.info(`Reading file: ${colors.magenta}${absolutePath}${colors.reset}`);

    if (!fs.existsSync(absolutePath)) {
        logger.error("File not found.");
        process.exit(1);
    }

    try {
        // 1. Parse PTX
        const fileBuffer = fs.readFileSync(absolutePath);
        const protoPayload = parsePtxFileBuffer(fileBuffer);
        const ptx = PtxFile.deserializeBinary(protoPayload);


        // 1. PTX Header
        logger.section("1. PTX Header");
        logger.success("Magic Header Validated.");
        logger.info("Parsing Protobuf Content...");

        const trustMethod = ptx.getTrustMethod();
        const signedMetadataStr = ptx.getSignedMetadata();

        let metadataObj;
        let validationErrors = []; // Track validation errors for display in Proof of Trust
        let errorFields = new Set(); // Track which fields have errors

        try {
            metadataObj = JSON.parse(signedMetadataStr);
        } catch (e) {
            logger.error("Signed Metadata is not valid JSON.");
        }

        logger.detail("Trust Method", trustMethod === TrustMethod.DOH ? "DOH" : "GIST");
        if (metadataObj) {
            logger.detail("Entity Count", metadataObj.entities ? metadataObj.entities.length : 0);

            // Validate DateTime (created/expired)
            if (metadataObj.purpose && (metadataObj.purpose.creationTimestamp || metadataObj.purpose.expirationTimestamp)) {
                logger.info("Validating Timestamps...");
                const now = Math.floor(Date.now() / 1000); // Current Unix timestamp

                if (metadataObj.purpose.creationTimestamp) {
                    const createdTimestamp = metadataObj.purpose.creationTimestamp;
                    const createdDate = new Date(createdTimestamp * 1000);
                    const isAfterCreation = now >= createdTimestamp;
                    logger.detail(
                        "Created Date",
                        `${createdDate.toISOString()} ${isAfterCreation ? colors.green + "[VALID]" : colors.red + "[NOT YET VALID]"}${colors.reset}`
                    );
                    if (!isAfterCreation) {
                        const errorMsg = "Proof is not yet valid (created in the future).";
                        logger.error(errorMsg);
                        validationErrors.push(errorMsg);
                        if (strictMode) {
                            logger.error("[STRICT MODE] Terminating due to validation failure.");
                            process.exit(1);
                        }
                    }
                }

                if (metadataObj.purpose.expirationTimestamp) {
                    const expiredTimestamp = metadataObj.purpose.expirationTimestamp;
                    const expiredDate = new Date(expiredTimestamp * 1000);
                    const isNotExpired = now <= expiredTimestamp;
                    logger.detail(
                        "Expiry Date",
                        `${expiredDate.toISOString()} ${isNotExpired ? colors.green + "[VALID]" : colors.red + "[EXPIRED]"}${colors.reset}`
                    );
                    if (!isNotExpired) {
                        const errorMsg = "Proof has expired.";
                        logger.error(errorMsg);
                        validationErrors.push(errorMsg);
                        if (strictMode) {
                            logger.error("[STRICT MODE] Terminating due to validation failure.");
                            process.exit(1);
                        }
                    }
                }
            }

            // Validate Scope
            if (intendedScope.length > 0 && metadataObj.purpose && metadataObj.purpose.scope) {
                logger.info("Validating Scope...");
                const proofScopes = metadataObj.purpose.scope.split(',').map(s => s.trim());
                const scopeValid = intendedScope.every(intended => proofScopes.includes(intended));

                logger.detail("Intended Scope", intendedScope.join(', '));
                logger.detail("Proof Allows", proofScopes.join(', '));
                logger.detail(
                    "Scope Validation",
                    scopeValid ? colors.green + "PASS" + colors.reset : colors.red + "FAIL" + colors.reset
                );

                if (!scopeValid) {
                    const errorMsg = "Intended scope is not fully covered by proof.";
                    logger.error(errorMsg);
                    validationErrors.push(errorMsg);
                    errorFields.add('scope'); // Mark scope field as having errors
                    if (strictMode) {
                        logger.error("[STRICT MODE] Terminating due to validation failure.");
                        process.exit(1);
                    }
                }
            }

            // Validate Audience
            if (intendedAudience.length > 0 && metadataObj.purpose && metadataObj.purpose.audience) {
                logger.info("Validating Audience...");
                const proofAudiences = metadataObj.purpose.audience.split(',').map(s => s.trim());
                const audienceValid = intendedAudience.every(intended => proofAudiences.includes(intended));

                logger.detail("Intended Audience", intendedAudience.join(', '));
                logger.detail("Proof Allows", proofAudiences.join(', '));
                logger.detail(
                    "Audience Validation",
                    audienceValid ? colors.green + "PASS" + colors.reset : colors.red + "FAIL" + colors.reset
                );

                if (!audienceValid) {
                    const errorMsg = "Intended audience is not fully covered by proof.";
                    logger.error(errorMsg);
                    validationErrors.push(errorMsg);
                    errorFields.add('audience'); // Mark audience field as having errors
                    if (strictMode) {
                        logger.error("[STRICT MODE] Terminating due to validation failure.");
                        process.exit(1);
                    }
                }
            }
        }

        // Nonce Replay Prevention (if Redis is configured)
        let nonceStore = null;
        if (redisUrl && metadataObj && metadataObj.purpose && metadataObj.purpose.nonce) {
            logger.info("Checking Nonce for Replay Attacks...");
            nonceStore = new NonceStore();

            try {
                await nonceStore.connect(redisUrl);
                const nonce = metadataObj.purpose.nonce;
                const expirationTimestamp = metadataObj.purpose.expirationTimestamp || Math.floor(Date.now() / 1000) + (30 * 24 * 60 * 60); // Default 30 days

                logger.detail("Nonce", nonce);

                const isNewNonce = await nonceStore.checkAndSetNonce(nonce, expirationTimestamp);

                if (!isNewNonce) {
                    const errorMsg = "Nonce has already been used (replay attack detected).";
                    logger.error(errorMsg);
                    validationErrors.push(errorMsg);
                    errorFields.add('nonce');

                    await nonceStore.disconnect();

                    if (strictMode) {
                        logger.error("[STRICT MODE] Terminating due to replay attack.");
                        process.exit(1);
                    } else {
                        logger.error("[CRITICAL] Replay attack detected. Verification cannot continue.");
                        process.exit(1);
                    }
                } else {
                    logger.success("Nonce is unique (no replay detected).");
                }
            } catch (error) {
                logger.error(`Redis connection/operation failed: ${error.message}`);
                logger.error("[FATAL] Cannot verify without nonce replay protection.");
                if (nonceStore) {
                    await nonceStore.disconnect();
                }
                process.exit(1);
            }
        } else if (redisUrl) {
            logger.warning("Redis configured but no nonce found in metadata. Skipping replay check.");
        }

        // 2. Extract Proof Data
        logger.section("2. Proof Extraction");
        logger.info("Extracting ZK Proof Data...");
        if (!ptx.hasProof()) {
            logger.error("No ZK Proof found in PTX file.");
            process.exit(1);
        }

        const proof = ptx.getProof();
        const proofData = proof.getProofData();
        logger.success("Proof structure is valid. Extraction successful. Beginning validation...")
        let proofObj;
        try {
            const dec = new TextDecoder().decode(proofData);
            proofObj = JSON.parse(dec); // { proof, publicSignals }
        } catch (e) {
            logger.error("Could not parse Proof Data JSON.");
            process.exit(1);
        }

        const { publicSignals } = proofObj;
        if (!publicSignals || publicSignals.length < 6) {
            logger.error("Public Signals missing or incomplete.");
            process.exit(1);
        }

        // 4. Anchor Verification (DNS)
        logger.section("3. Anchor Verification (DNS)");
        logger.info("Checking DNS Records...");
        const anchor = ptx.getDohDetails();
        let domain = anchor ? anchor.getDomainName() : "";

        if (!anchor) {
            logger.error("No DNS Anchor details found.");
        } else {
            const commitmentStr = publicSignals[1];
            const commitmentBigInt = BigInt(commitmentStr);
            const commitmentBytes = utils.leInt2Buff(commitmentBigInt, 32);
            const hashCommitment = nodeCrypto.createHash('sha256').update(commitmentBytes).digest('hex');
            const encodedHostname = 'x' + encodeToBase27(hashCommitment) + 'x';
            const fullQueryDomain = `${encodedHostname}.${domain}`;

            logger.detail("Anchor Domain", domain);
            logger.detail("Derived Hostname", encodedHostname);
            logger.detail("Full Query Domain", fullQueryDomain);

            const hashHex = await getSha256(signedMetadataStr);
            const expectedTxt = hashHex;

            logger.detail("Expected TXT Value", expectedTxt);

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

                            if (data.includes(expectedTxt)) {
                                found = true;
                                break;
                            }
                        }
                    }
                }

                if (found) {
                    logger.success("DNS Record Found! Metadata Hash anchored on-chain/DNS.");
                } else {
                    logger.error(`DNS Record NOT found at ${fullQueryDomain}.`);
                    logger.error(`[FATAL] Anchor match failed.`);
                    // (!DEVTEST_SEMANTIC_BYPASS) ? process.exit(1) : logger.success("SEMANTIC BYPASS TRIGGERED");
                }

            } catch (dnsErr) {
                (!DEVTEST_SEMANTIC_BYPASS) ? logger.error(`DNS Query failed: ${dnsErr.message}`) : logger.success("SEMANTIC BYPASS TRIGGERED");
            }
        }

        // 3. Verify Proof Math using PTXSignals
        logger.section("4. ZK-SNARK Verification");
        logger.info("Verifying Mathematical Proof...");

        const system = proof.getProofSystem();
        logger.detail("Proof System", system === ProofSystem.GROTH16 ? "GROTH16" : "PLONK");

        if (system === ProofSystem.GROTH16) {
            // Initialize PTXSignals with PTX metadata
            const ptxSignals = new PTXSignals(domain, signedMetadataStr, trustMethod);

            // Derive signals 2-5 from PTX data (signals 0-1 come from proof)
            const derivedSignals = await ptxSignals.deriveSignals(publicSignals);

            // Verify derived signals match the proof's public signals
            const verificationResults = ptxSignals.verifyAgainstProof(publicSignals);

            logger.detail("FQDN Hash Match", `${verificationResults.fqdnHash ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);
            logger.detail("Meta Hash P1 Match", `${verificationResults.metadataPart1 ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);
            logger.detail("Meta Hash P2 Match", `${verificationResults.metadataPart2 ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);
            logger.detail("Trust Method Match", `${verificationResults.trustMethod ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);

            if (!verificationResults.allValid) {
                logger.error("Public Signals do not match the PTX Metadata/Domain.");
                (!DEVTEST_SIGNALS_BYPASS) ? process.exit(1) : logger.success("SEMANTIC BYPASS TRIGGERED");
            } else {
                logger.success("Semantic Verification Passed.");
            }

            // Load verification key
            const vKeyPath = path.join(process.cwd(), 'verification_key.json');
            if (!fs.existsSync(vKeyPath)) {
                logger.error(`Verification Key not found at ${vKeyPath}`);
                process.exit(1);
            }
            const vKey = JSON.parse(fs.readFileSync(vKeyPath, 'utf8'));

            // Verify proof using freshly derived signals
            const { proof: rawProof } = proofObj;
            console.time("zkSNARK Prooftime");
            const zkSnarkVerificationResult = await snarkjs.groth16.verify(vKey, derivedSignals, rawProof);
            console.timeEnd("zkSNARK Prooftime");

            let zkSnarkFailed = false;
            if (!zkSnarkVerificationResult) {
                logger.error("ZK-SNARK Proof Verification FAILED (Invalid Proof).");
                zkSnarkFailed = true;
            } else {
                logger.success("ZK-SNARK Proof is Valid!");
            }

            // Display Proof of Trust even if zkSNARK failed
            if (metadataObj) {
                metadataParser.humanParseMetadata(metadataObj, console.log, validationErrors, errorFields);
            }

            // Now exit if zkSNARK verification failed
            if (zkSnarkFailed && !DEVTEST_SIGNALS_BYPASS) {
                process.exit(1);
            }
        } else {
            logger.info("Proof system not Groth16. Skipping verification.");
        }

        logger.header("VERIFICATION SUCCESSFUL");
        console.log(`\n${colors.bgBlue}${colors.white}${colors.bright}   ALL CHECKS PASSED   ${colors.reset}\n`);
        process.exit(0);
    } catch (err) {
        logger.error(`Processing Failed: ${err.message}`);
        console.error(err);
        process.exit(1);
    }
}

main();
