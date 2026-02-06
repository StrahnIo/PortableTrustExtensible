const nodeCrypto = require('crypto');

const SNARK_FIELD_SIZE = BigInt('21888242871839275222246405745257275088548364400416034343698204186575808495617');

/**
 * PTXSignals - Handles derivation and verification of ZK-SNARK public signals
 */
class PTXSignals {
    constructor(domain, metadataString, trustMethod) {
        this.domain = domain;
        this.metadataString = metadataString;
        this.trustMethod = trustMethod;
        this.signals = null;
    }

    /**
     * Compute SHA256 hash of a string
     */
    async getSha256(str) {
        const hash = nodeCrypto.createHash('sha256');
        hash.update(str);
        return hash.digest('hex');
    }

    /**
     * Split a 256-bit hash into two 128-bit field elements
     */
    splitHashToFieldElements(hexString) {
        const fullValue = BigInt('0x' + hexString);
        const mask128 = (1n << 128n) - 1n;
        const p1 = fullValue & mask128;
        const p2 = (fullValue >> 128n) & mask128;
        return [p1, p2];
    }

    /**
     * Derive public signals 2-5 from PTX metadata
     * Signal 0: Derived private key (from circuit - cannot derive)
     * Signal 1: Commitment (from circuit - cannot derive)
     * Signal 2: FQDN hash
     * Signal 3: Metadata hash part 1
     * Signal 4: Metadata hash part 2
     * Signal 5: Trust method
     */
    async deriveSignals(proofPublicSignals) {
        // Signal 2: FQDN Hash
        const domainHashHex = await this.getSha256(this.domain);
        const signal2 = BigInt('0x' + domainHashHex) % SNARK_FIELD_SIZE;

        // Signals 3-4: Metadata Hash Parts
        const metaHashHex = await this.getSha256(this.metadataString);
        const [signal3, signal4] = this.splitHashToFieldElements(metaHashHex);

        // Signal 5: Trust Method
        const signal5 = BigInt(this.trustMethod);

        // Construct full public signals array
        // Signals 0-1 come from the proof (commitment & derived key)
        // Signals 2-5 are freshly derived
        this.signals = [
            proofPublicSignals[0], // Signal 0: Derived private key (from proof)
            proofPublicSignals[1], // Signal 1: Commitment (from proof)
            signal2.toString(),    // Signal 2: FQDN hash (derived)
            signal3.toString(),    // Signal 3: Metadata part 1 (derived)
            signal4.toString(),    // Signal 4: Metadata part 2 (derived)
            signal5.toString()     // Signal 5: Trust method (derived)
        ];

        return this.signals;
    }

    /**
     * Verify that derived signals match the proof's public signals
     */
    verifyAgainstProof(proofPublicSignals) {
        if (!this.signals) {
            throw new Error('Signals not yet derived. Call deriveSignals() first.');
        }

        const results = {
            fqdnHash: this.signals[2] === proofPublicSignals[2],
            metadataPart1: this.signals[3] === proofPublicSignals[3],
            metadataPart2: this.signals[4] === proofPublicSignals[4],
            trustMethod: this.signals[5] === proofPublicSignals[5]
        };

        results.allValid = Object.values(results).every(v => v === true);

        return results;
    }

    /**
     * Get the full public signals array for verification
     */
    getSignals() {
        if (!this.signals) {
            throw new Error('Signals not yet derived. Call deriveSignals() first.');
        }
        return this.signals;
    }

    /**
     * Get individual signal details for logging
     */
    getSignalDetails() {
        if (!this.signals) {
            throw new Error('Signals not yet derived. Call deriveSignals() first.');
        }

        return {
            derivedKey: { index: 0, value: this.signals[0], source: 'proof' },
            commitment: { index: 1, value: this.signals[1], source: 'proof' },
            fqdnHash: { index: 2, value: this.signals[2], source: 'derived', input: this.domain },
            metadataPart1: { index: 3, value: this.signals[3], source: 'derived', input: 'metadata' },
            metadataPart2: { index: 4, value: this.signals[4], source: 'derived', input: 'metadata' },
            trustMethod: { index: 5, value: this.signals[5], source: 'derived', input: this.trustMethod }
        };
    }
}

module.exports = PTXSignals;
