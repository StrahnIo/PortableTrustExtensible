import { groth16 } from 'snarkjs';
import { createHash } from 'crypto';
import { ProofData } from '../types';

const SNARK_FIELD_SIZE = BigInt('21888242871839275222246405745257275088548364400416034343698204186575808495617');

export class Groth16Verifier {

    /**
     * Splits a hex string into two Field Elements (128 bits each) for the circuit.
     */
    private splitHashToFieldElements(hexString: string): [bigint, bigint] {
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
    async verifySemantics(
        publicSignals: string[],
        domain: string,
        metadataString: string,
        trustMethod: bigint
    ): Promise<{ valid: boolean; error?: string }> {

        // 1. Check FQDN Hash (Signal 2)
        const domainHashHex = createHash('sha256').update(domain).digest('hex');
        const expectedFqdnHash = BigInt('0x' + domainHashHex) % SNARK_FIELD_SIZE;

        if (BigInt(publicSignals[2]) !== expectedFqdnHash) {
            return { valid: false, error: `FQDN hash mismatch. Expected ${expectedFqdnHash}, got ${publicSignals[2]}` };
        }

        // 2. Check Metadata Hash Parts (Signals 3 & 4)
        const metaHashHex = createHash('sha256').update(metadataString).digest('hex');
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
    async verifyProof(verificationKey: any, proofData: ProofData): Promise<boolean> {
        try {
            const isValid = await groth16.verify(verificationKey, proofData.publicSignals, proofData.proof);
            return isValid;
        } catch (error) {
            console.error('Groth16 verification threw an error:', error);
            return false;
        }
    }
}
