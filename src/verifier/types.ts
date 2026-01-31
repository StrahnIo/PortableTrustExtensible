
/**
 * Result of a PTX file verification attempt.
 */
export interface VerificationResult {
    /**
     * Overall success of the verification.
     */
    isValid: boolean;

    /**
     * The trust method used (e.g., "DOH" or "GIST"), if valid.
     */
    trustMethod?: string;

    /**
     * The domain or URL where the commitment was found, if valid.
     */
    anchorLocation?: string;

    /**
     * The reason for failure, if the verification was invalid.
     */
    error?: string;

    /**
     * The parsed metadata object, if signature verification passed.
     */
    metadata?: any;

    /**
     * Detailed logs or steps taken during the verification process.
     */
    details?: string[];
}

/**
 * Configuration for the Verifier.
 */
export interface VerifierConfig {
    /**
     * Custom DNS resolver URL (e.g., https://cloudflare-dns.com/dns-query).
     */
    dnsResolverUrl?: string;

    /**
     * Path or object containing the verification key(s) for the supported circuits.
     * key: verificationKeyId, value: verification key object
     */
    verificationKeys: Record<string, any>;
}

export interface ProofData {
    proof: any;
    publicSignals: string[];
}
