"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DnsVerifier = void 0;
const dohjs_1 = require("dohjs");
const crypto_1 = require("crypto");
/**
 * Encodes a hex string to Base27 (lowercase a-z and hyphen).
 * Matches the frontend implementation.
 */
function encodeToBase27(hexString) {
    const ALPHABET = "abcdefghijklmnopqrstuvwxyz-";
    const BASE = BigInt(ALPHABET.length);
    let largeInteger = BigInt('0x' + hexString);
    if (largeInteger === 0n)
        return ALPHABET[0];
    let resultChars = [];
    while (largeInteger > 0n) {
        const remainder = Number(largeInteger % BASE);
        resultChars.push(ALPHABET[remainder]);
        largeInteger = largeInteger / BASE;
    }
    return resultChars.reverse().join('');
}
class DnsVerifier {
    constructor(resolverUrl = 'https://cloudflare-dns.com/dns-query') {
        this.resolverUrl = resolverUrl;
    }
    /**
     * Verifies that the commitment is anchored in a TXT record at the expected domain.
     *
     * @param domain The domain name from the anchor (e.g., example.com).
     * @param commitment The public commitment string (BigInt string) from the ZK proof public signals.
     * @param metadataString The raw signed metadata string.
     * @returns True if the anchoring TXT record is found.
     */
    async verifyAnchor(domain, commitment, metadataString) {
        // 1. Derive Expected Hostname from Commitment
        // Commitment -> Little Endian Bytes -> SHA256 -> Base27
        const commitmentBigInt = BigInt(commitment);
        // Manual LE conversion (since we want to avoid extra heavy deps if possible, but we can use Buffer)
        // Note: verify.js used ffjavascript utils.leInt2Buff, let's try to do it with native BigInt to Buffer if possible or stick to simple logic
        // But for consistency with verify.js which used utils.leInt2Buff(commitmentBigInt, 32)
        // We will implement a simple leInt2Buff for 32 bytes
        const commitmentBytes = Buffer.alloc(32);
        let temp = commitmentBigInt;
        for (let i = 0; i < 32; i++) {
            commitmentBytes[i] = Number(temp & 0xffn);
            temp >>= 8n;
        }
        const hashCommitment = (0, crypto_1.createHash)('sha256').update(commitmentBytes).digest('hex');
        const encodedHostname = 'x' + encodeToBase27(hashCommitment) + 'x';
        const fullQueryDomain = `${encodedHostname}.${domain}`;
        // 2. Calculate Expected TXT Record Value (SHA256 of metadata)
        const expectedTxt = (0, crypto_1.createHash)('sha256').update(metadataString).digest('hex');
        // 3. Query DNS
        const resolver = new dohjs_1.DohResolver(this.resolverUrl);
        try {
            const response = await resolver.query(fullQueryDomain, 'TXT');
            if (response.answers) {
                for (const ans of response.answers) {
                    if (ans.type === 'TXT') {
                        // dohjs returns data as string or Uint8Array, or array of strings
                        let data = '';
                        if (Array.isArray(ans.data)) {
                            data = ans.data.map((d) => typeof d === 'string' ? d : new TextDecoder().decode(d)).join('');
                        }
                        else {
                            data = typeof ans.data === 'string' ? ans.data : new TextDecoder().decode(ans.data);
                        }
                        if (data.includes(expectedTxt)) {
                            return { verified: true, expectedTxt, fullQueryDomain };
                        }
                    }
                }
            }
        }
        catch (error) {
            console.error(`DNS query failed for ${fullQueryDomain}:`, error);
        }
        return { verified: false, expectedTxt, fullQueryDomain };
    }
}
exports.DnsVerifier = DnsVerifier;
