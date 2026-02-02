"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.Groth16Verifier = void 0;
const snarkjs_1 = require("snarkjs");
const crypto_1 = require("crypto");
const SNARK_FIELD_SIZE = BigInt('21888242871839275222246405745257275088548364400416034343698204186575808495617');
class Groth16Verifier {
    /**
     * Splits a hex string into two Field Elements (128 bits each) for the circuit.
     */
    splitHashToFieldElements(hexString) {
        const fullValue = BigInt('0x' + hexString);
        const mask128 = (1n << 128n) - 1n;
        const p1 = fullValue & mask128;
        const p2 = (fullValue >> 128n) & mask128;
        return [p1, p2];
    }
    /**
     * Verifies the semantic integrity of the public signals against the PTX metadata.
     * This checks that the proof actually "talks about" the data in the file.
     */
    async verifySemantics(publicSignals, domain, metadataString, trustMethod) {
        // 1. Check FQDN Hash (Signal 2)
        const domainHashHex = (0, crypto_1.createHash)('sha256').update(domain).digest('hex');
        const expectedFqdnHash = BigInt('0x' + domainHashHex) % SNARK_FIELD_SIZE;
        if (BigInt(publicSignals[2]) !== expectedFqdnHash) {
            return { valid: false, error: `FQDN hash mismatch. Expected ${expectedFqdnHash}, got ${publicSignals[2]}` };
        }
        // 2. Check Metadata Hash Parts (Signals 3 & 4)
        const metaHashHex = (0, crypto_1.createHash)('sha256').update(metadataString).digest('hex');
        const [expMetaP1, expMetaP2] = this.splitHashToFieldElements(metaHashHex);
        if (BigInt(publicSignals[3]) !== expMetaP1) {
            return { valid: false, error: `Metadata Part 1 mismatch.` };
        }
        if (BigInt(publicSignals[4]) !== expMetaP2) {
            return { valid: false, error: `Metadata Part 2 mismatch.` };
        }
        // 3. Check Trust Method (Signal 5)
        if (BigInt(publicSignals[5]) !== trustMethod) {
            return { valid: false, error: `Trust method mismatch. Expected ${trustMethod}, got ${publicSignals[5]}` };
        }
        return { valid: true };
    }
    /**
     * Verifies the Cryptographic Proof using snarkjs.
     */
    async verifyProof(verificationKey, proofData) {
        try {
            const isValid = await snarkjs_1.groth16.verify(verificationKey, proofData.publicSignals, proofData.proof);
            return isValid;
        }
        catch (error) {
            console.error('Groth16 verification threw an error:', error);
            return false;
        }
    }
}
exports.Groth16Verifier = Groth16Verifier;
