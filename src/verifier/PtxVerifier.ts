import { PtxFile, TrustMethod, ProofSystem } from '../ptx_pb';
import { VerificationResult, VerifierConfig, ProofData } from './types';
import { DnsVerifier } from './strategies/DnsVerifier';
import { Groth16Verifier } from './strategies/Groth16Verifier';

export class PtxVerifier {
    private config: VerifierConfig;
    private dnsVerifier: DnsVerifier;
    private groth16Verifier: Groth16Verifier;

    constructor(config: VerifierConfig) {
        this.config = config;
        this.dnsVerifier = new DnsVerifier(config.dnsResolverUrl);
        this.groth16Verifier = new Groth16Verifier();
    }

    /**
     * Verifies a PTX file.
     * @param ptx The deserialized PtxFile object.
     */
    async verify(ptx: PtxFile): Promise<VerificationResult> {
        const details: string[] = [];
        details.push("Starting verification...");

        // 1. Basic Extraction
        const trustMethod = ptx.getTrustMethod();
        const signedMetadataStr = ptx.getSignedMetadata();

        if (!ptx.hasProof()) {
            return { isValid: false, error: "No zero-knowledge proof found in the PTX file.", details };
        }
        const proofMsg = ptx.getProof()!;

        // Parse Metadata
        let metadataObj;
        try {
            metadataObj = JSON.parse(signedMetadataStr);
            details.push("Metadata successfully parsed.");
        } catch (e) {
            return { isValid: false, error: "Signed metadata is not valid JSON.", details };
        }

        // Parse Proof Data
        let proofData: ProofData;
        try {
            const rawProofData = proofMsg.getProofData();
            // Handle both Uint8Array and string (base64) cases if necessary, 
            // but generated types say Uint8Array | string.
            // TextDecoder usually needs Uint8Array.
            let bytes: Uint8Array;
            if (typeof rawProofData === 'string') {
                bytes = Buffer.from(rawProofData, 'base64');
            } else {
                bytes = rawProofData;
            }

            const dec = new TextDecoder().decode(bytes);
            proofData = JSON.parse(dec); // { proof, publicSignals }
            details.push("Proof data successfully parsed.");
        } catch (e) {
            return { isValid: false, error: "Could not parse proof data JSON.", details };
        }

        if (!proofData.publicSignals || proofData.publicSignals.length < 6) {
            return { isValid: false, error: "Public signals missing or incomplete.", details };
        }

        // 2. Resolve Anchor
        let anchorDomain = "";
        let isAnchorVerified = false;

        const commitment = proofData.publicSignals[1];

        if (trustMethod === TrustMethod.DOH) {
            const anchor = ptx.getDohDetails();
            if (!anchor) {
                return { isValid: false, error: "Trust method is DOH but DohDetails are missing.", details };
            }
            anchorDomain = anchor.getDomainName();
            details.push(`Trust Method: DOH. Anchor Domain: ${anchorDomain}`);

            const dnsResult = await this.dnsVerifier.verifyAnchor(anchorDomain, commitment, signedMetadataStr);

            if (dnsResult.verified) {
                isAnchorVerified = true;
                details.push(`DNS anchor checked: PASS. Found TXT record at ${dnsResult.fullQueryDomain}`);
            } else {
                details.push(`DNS anchor checked: FAIL. No matching TXT record at ${dnsResult.fullQueryDomain}`);
                // Proceeding to check math even if DNS fails? usually no, but let's stick to strict verification for the result
                // verify.js said "Don't exit, proceed to ZK verify", but for a library isValid should likely be false.
                // However, we can return isValid: false but still run the ZK check for debugging?
                // For a `verify` function returning a result, it should probably return partial results if needed.
                // Let's mark it as failed but continue to see if the proof itself is valid.
            }
        } else if (trustMethod === TrustMethod.GIST) {
            // GIST implementation omitted for now (as in verify.js)
            details.push("Trust Method: GIST. Not implemented yet.");
        } else {
            return { isValid: false, error: "Unknown or Unspecified Trust Method.", details };
        }

        // 3. Verify ZK Proof
        const system = proofMsg.getProofSystem();
        const vKeyId = proofMsg.getVerificationKeyId();

        let isZkVerified = false;
        let isSemanticVerified = false;

        if (system === ProofSystem.GROTH16) {
            details.push("Proof System: GROTH16");

            // Semantic Check
            const trustMethodInt = BigInt(trustMethod);
            const semanticResult = await this.groth16Verifier.verifySemantics(
                proofData.publicSignals,
                anchorDomain,
                signedMetadataStr,
                trustMethodInt
            );

            if (semanticResult.valid) {
                isSemanticVerified = true;
                details.push("Semantic Verification: PASS");
            } else {
                details.push(`Semantic Verification: FAIL. ${semanticResult.error}`);
            }

            // Crypto Check
            const vKey = this.config.verificationKeys[vKeyId];
            if (!vKey) {
                details.push(`Verification Key ID '${vKeyId}' not found in config.`);
            } else {
                isZkVerified = await this.groth16Verifier.verifyProof(vKey, proofData);
                details.push(`Crypto Verification: ${isZkVerified ? 'PASS' : 'FAIL'}`);
            }

        } else {
            details.push(`Unsupported Proof System ID: ${system}`);
        }

        const isValid = isAnchorVerified && isSemanticVerified && isZkVerified;

        if (!isValid) {
            console.log("Validation failed details:", details);
        }

        return {
            isValid,
            trustMethod: trustMethod === TrustMethod.DOH ? "DOH" : trustMethod === TrustMethod.GIST ? "GIST" : "UNKNOWN",
            anchorLocation: anchorDomain,
            metadata: metadataObj,
            details,
            error: isValid ? undefined : "Verification failed (check details)."
        };
    }
}
