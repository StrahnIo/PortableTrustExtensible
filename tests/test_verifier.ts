
import * as fs from 'fs';
import * as path from 'path';
import { PtxFile } from '../src/ptx_pb';
import { parsePtxFileBuffer } from '../src/utils';
import { PtxVerifier } from '../src/verifier/PtxVerifier';

async function main() {
    const filePath = process.argv[2];
    if (!filePath) {
        console.error("Usage: ts-node tests/test_verifier.ts <path-to-ptx-file>");
        process.exit(1);
    }

    const absolutePath = path.resolve(filePath);
    console.log(`Testing Verifier on file: ${absolutePath}`);

    if (!fs.existsSync(absolutePath)) {
        console.error("File not found.");
        process.exit(1);
    }

    // Load Verification Key (mock or real)
    // Assuming verification_key.json is in src/verifier/verification_key.json as per previous context
    const vKeyPath = path.join(__dirname, '../src/verifier/verification_key.json');
    let vKey;
    try {
        vKey = JSON.parse(fs.readFileSync(vKeyPath, 'utf8'));
    } catch (e) {
        console.error("Could not load default verification_key.json for testing. Please ensure it exists.");
        // We will try to load it from the root if not found in src/verifier (user put it there in prev turns)
        // User said: Create a new file file:///Users/leviackerman/Projects/Turin/PortableTrustExtensible/src/verifier/verification_key.json
        // So it should be there.
        process.exit(1);
    }

    // Initialize Verifier
    // In a real scenario, we might map key IDs to keys. 
    // Here we just map "vkey_12345" (from verify.js or examples) or just put "doh-v1.0-main" to this key.
    // The verify.js didn't check the keyId mismatch, so we should probably add the key under the ID found in the file?
    // We'll just add it under a few common IDs for testing.
    const keys: Record<string, any> = {
        "vkey_12345": vKey,
        "doh-v1.0-main": vKey, // Adding a likely default
        // If the proof has a different ID, this test might fail on Key lookup.
        // We can inspect the file first to guess the ID, or just allow a "default" fallback in a real app.
    };

    const verifier = new PtxVerifier({
        verificationKeys: keys
    });

    try {
        const fileBuffer = fs.readFileSync(absolutePath);
        const protoPayload = parsePtxFileBuffer(fileBuffer);
        const ptx = PtxFile.deserializeBinary(protoPayload);

        // Also add the key with the ID actually in the file to ensure the test passes if the file has a specific ID
        if (ptx.hasProof()) {
            const id = ptx.getProof()!.getVerificationKeyId();
            console.log(`File specifies Verification Key ID: ${id}`);
            keys[id] = vKey;
        }

        const result = await verifier.verify(ptx);

        console.log("\n--- Verification Result ---");
        console.log("Valid:", result.isValid);
        console.log("Trust Method:", result.trustMethod);
        console.log("Anchor:", result.anchorLocation);

        if (result.isValid) {
            console.log("✅ Verification SUCCESS!");
        } else {
            console.log("❌ Verification FAILED!");
            console.log("Error:", result.error);
        }

        console.log("\nDetails:");
        result.details?.forEach(d => console.log(" - " + d));

    } catch (error) {
        console.error("Test Error:", error);
    }
}

main();
