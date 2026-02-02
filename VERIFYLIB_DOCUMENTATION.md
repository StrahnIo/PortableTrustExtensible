# PTX Verification Library

The PTX Verification Library provides a programmatic way to verify Portable Trust Extensible (PTX) files in Node.js applications. It handles parsing, anchor verification (DNS/Gist), and zero-knowledge proof verification.

## Usage

### 1. Import the Verifier

```typescript
import { PtxFile, PtxVerifier, parsePtxFileBuffer } from 'portable-trust-extensible';
import * as fs from 'fs';
```

### 2. Configuration

You need to provide the verification keys for the circuits you expect to verify.

```typescript
const config = {
    // Optional: Custom DNS Resolver (defaults to Cloudflare)
    dnsResolverUrl: 'https://cloudflare-dns.com/dns-query',
    
    // Required: Map of Verification Key IDs to their JSON objects
    verificationKeys: {
        "vkey_12345": require('./verification_key.json')
    }
};

const verifier = new PtxVerifier(config);
```

### 3. Verify a File

```typescript
async function verifyCredential(filePath: string) {
    try {
        // Read and parse the file
        const fileBuffer = fs.readFileSync(filePath);
        const protoPayload = parsePtxFileBuffer(fileBuffer);
        const ptx = PtxFile.deserializeBinary(protoPayload);

        // Verify
        const result = await verifier.verify(ptx);

        if (result.isValid) {
            console.log("Verification Successful!");
            console.log("Trust Method:", result.trustMethod);
            console.log("Anchor:", result.anchorLocation);
            console.log("Metadata:", result.metadata);
        } else {
            console.error("Verification Failed:", result.error);
        }
        
    } catch (err) {
        console.error("Error processing file:", err);
    }
}
```

## API Reference

### `PtxVerifier`

#### `constructor(config: VerifierConfig)`
Creates a new verifier instance.

#### `verify(ptx: PtxFile): Promise<VerificationResult>`
Performs the full verification pipeline:
1.  **Metadata Parsing**: Checks if the signed metadata is valid JSON.
2.  **Anchor Verification**: Checks if the specific trust method (e.g., DNS) anchors the commitment.
3.  **Semantic Verification**: Ensures the `publicSignals` match the claim (Domain, Metadata, TrustMethod).
4.  **Proof Verification**: cryptographic check of the SNARK proof.

### `VerificationResult`

| Property | Type | Description |
| :--- | :--- | :--- |
| `isValid` | `boolean` | `true` if all checks passed. |
| `trustMethod` | `string` | The method used (e.g., "DOH"). |
| `anchorLocation` | `string` | The domain or URL providing the anchor. |
| `error` | `string` | Error message if invalid. |
| `metadata` | `any` | The parsed metadata object. |
| `details` | `string[]` | Log of verification steps. |

### `VerifierConfig`

| Property | Type | Description |
| :--- | :--- | :--- |
| `dnsResolverUrl` | `string` | URL for the DoH resolver (Optional). |
| `verificationKeys` | `Record<string, any>` | Map of Key IDs to Verification Keys. |
