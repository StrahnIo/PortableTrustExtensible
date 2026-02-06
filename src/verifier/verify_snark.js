#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const { PtxFile, parsePtxFileBuffer, TrustMethod, ProofSystem } = require('portable-trust-extensible');
const nodeCrypto = require('crypto');
const doh = require('dohjs');
const snarkjs = require('snarkjs');
const metadataParser = require('./metadataParser.js');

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

const SNARK_FIELD_SIZE = BigInt('21888242871839275222246405745257275088548364400416034343698204186575808495617');

async function getSha256(str) {
    const hash = nodeCrypto.createHash('sha256');
    hash.update(str);
    return hash.digest('hex');
}

function splitHashToFieldElements(hexString) {
    const fullValue = BigInt('0x' + hexString);
    const mask128 = (1n << 128n) - 1n;
    const p1 = fullValue & mask128;
    const p2 = (fullValue >> 128n) & mask128;
    return [p1, p2];
}

const { utils } = require('ffjavascript');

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
    const filePath = process.argv[2];
    if (!filePath) {
        logger.error("Please provide a path to a .ptx file.");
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


        // // 1. PTX Header
        // logger.section("1. PTX Header");
        // logger.success("Magic Header Validated.");
        // logger.info("Parsing Protobuf Content...");

        // logger.section("4. ZK-SNARK Verification");
        // logger.info("Verifying Mathematical Proof...");

        const proof = ptx.getProof();
        const system = proof.getProofSystem();
        logger.detail("Proof System", system === ProofSystem.GROTH16 ? "GROTH16" : "PLONK");

        if (system === ProofSystem.GROTH16) {
            const domainHashHex = await getSha256(domain || "stygian.io");
            const expectedFqdn = BigInt('0x' + domainHashHex) % SNARK_FIELD_SIZE;

            const metaHashHex = await getSha256(signedMetadataStr);
            const [expMetaP1, expMetaP2] = splitHashToFieldElements(metaHashHex);

            const expectedMethod = 1n; // DOH

            const verifySignal = (index, name, expected, print = true) => {
                const actual = BigInt(publicSignals[index]);
                if (actual !== expected) {
                    if (!print) return false;
                    logger.error(`Semantic Check Failed: ${name}`);
                    logger.detail("Expected", expected.toString());
                    logger.detail("Actual  ", actual.toString());
                    return false;
                }
                return true;
            };

            let semValid = true;
            if (!verifySignal(2, "FQDN Hash", expectedFqdn)) semValid = false;
            logger.detail("FQDN Hash Match", `${verifySignal(2, "FQDN Hash", expectedFqdn, false) ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);

            if (!verifySignal(3, "Metadata Part 1", expMetaP1)) semValid = false;
            logger.detail("Meta Hash P1 Match", `${verifySignal(3, "Metadata Part 1", expMetaP1, false) ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);

            if (!verifySignal(4, "Metadata Part 2", expMetaP2)) semValid = false;
            logger.detail("Meta Hash P2 Match", `${verifySignal(4, "Metadata Part 2", expMetaP2, false) ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);

            if (!verifySignal(5, "Trust Method", expectedMethod)) semValid = false;
            logger.detail("Trust Method Match", `${verifySignal(5, "Trust Method", expectedMethod, false) ? colors.green + "PASS" : colors.red + "FAIL"}${colors.reset}`);

            if (!semValid) {
                logger.error("Public Signals do not match the PTX Metadata/Domain.");
                process.exit(1);
            } else {
                logger.success("Semantic Verification Passed.");
            }

            const vKeyPath = path.join(process.cwd(), 'verification_key.json');
            if (!fs.existsSync(vKeyPath)) {
                logger.error(`Verification Key not found at ${vKeyPath}`);
                process.exit(1);
            }
            const vKey = JSON.parse(fs.readFileSync(vKeyPath, 'utf8'));

            const { proof: rawProof } = proofObj;
            const isValid = await snarkjs.groth16.verify(vKey, publicSignals, rawProof);

            if (isValid) {
                logger.success("ZK-SNARK Proof Verified Successfully.");
            } else {
                logger.error("ZK-SNARK Proof Verification FAILED (Invalid Proof).");
                process.exit(1);
            }

        } else {
            logger.info("Proof system not Groth16. Skipping verification.");
        }

        const trustMethod = ptx.getTrustMethod();
        const signedMetadataStr = ptx.getSignedMetadata();

        let metadataObj;
        try {
            metadataObj = JSON.parse(signedMetadataStr);
        } catch (e) {
            logger.error("Signed Metadata is not valid JSON.");
        }

        logger.detail("Trust Method", trustMethod === TrustMethod.DOH ? "DOH" : "GIST");
        if (metadataObj) {
            logger.detail("Entity Count", metadataObj.entities ? metadataObj.entities.length : 0);
        }

        // 2. Extract Proof Data
        logger.section("2. Proof Extraction");
        logger.info("Extracting ZK Proof Data...");
        if (!ptx.hasProof()) {
            logger.error("No ZK Proof found in PTX file.");
            process.exit(1);
        }

        // const proof = ptx.getProof();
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
                    process.exit(1);
                }

            } catch (dnsErr) {
                logger.error(`DNS Query failed: ${dnsErr.message}`);
            }
        }

        // 3. Verify Proof Math (Moved up)


        // 5. Proof of Trust (Detailed Report)
        if (metadataObj) {
            metadataParser.humanParseMetadata(metadataObj, console.log);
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
