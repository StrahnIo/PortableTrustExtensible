import { PtxFile } from '../ptx_pb';
import { VerificationResult, VerifierConfig } from './types';
export declare class PtxVerifier {
    private config;
    private dnsVerifier;
    private groth16Verifier;
    constructor(config: VerifierConfig);
    /**
     * Verifies a PTX file.
     * @param ptx The deserialized PtxFile object.
     */
    verify(ptx: PtxFile): Promise<VerificationResult>;
}
