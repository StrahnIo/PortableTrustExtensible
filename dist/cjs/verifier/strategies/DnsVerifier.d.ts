export declare class DnsVerifier {
    private resolverUrl;
    constructor(resolverUrl?: string);
    /**
     * Verifies that the commitment is anchored in a TXT record at the expected domain.
     *
     * @param domain The domain name from the anchor (e.g., example.com).
     * @param commitment The public commitment string (BigInt string) from the ZK proof public signals.
     * @param metadataString The raw signed metadata string.
     * @returns True if the anchoring TXT record is found.
     */
    verifyAnchor(domain: string, commitment: string, metadataString: string): Promise<{
        verified: boolean;
        expectedTxt?: string;
        fullQueryDomain?: string;
    }>;
}
