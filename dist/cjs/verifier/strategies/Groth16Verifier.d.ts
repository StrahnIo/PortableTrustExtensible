import { ProofData } from '../types';
export declare class Groth16Verifier {
    /**
     * Splits a hex string into two Field Elements (128 bits each) for the circuit.
     */
    private splitHashToFieldElements;
    /**
     * Verifies the semantic integrity of the public signals against the PTX metadata.
     * This checks that the proof actually "talks about" the data in the file.
     */
    verifySemantics(publicSignals: string[], domain: string, metadataString: string, trustMethod: bigint): Promise<{
        valid: boolean;
        error?: string;
    }>;
    /**
     * Verifies the Cryptographic Proof using snarkjs.
     */
    verifyProof(verificationKey: any, proofData: ProofData): Promise<boolean>;
}
