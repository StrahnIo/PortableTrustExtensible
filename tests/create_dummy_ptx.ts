
import { PtxFile, TrustMethod, ZkProof, ProofSystem, DohAnchor } from '../src/ptx_pb';
import { createPtxFileBuffer } from '../src/utils';
import * as fs from 'fs';

// Mock Proof Data (structure only, not mathematically valid for verification unless we use real inputs)
const mockProof = {
    proof: {
        pi_a: ["0", "0", "1"],
        pi_b: [["0", "0"], ["0", "0"], ["1", "0"]],
        pi_c: ["0", "0", "1"],
        protocol: "groth16",
        curve: "bn128"
    },
    publicSignals: ["0", "0", "0", "0", "0", "0"]
};

const proofBytes = new TextEncoder().encode(JSON.stringify(mockProof));

const ptx = new PtxFile();
ptx.setTrustMethod(TrustMethod.DOH);

const proof = new ZkProof();
proof.setProofSystem(ProofSystem.GROTH16);
proof.setVerificationKeyId("test-key-id");
proof.setProofData(proofBytes);
ptx.setProof(proof);

ptx.setSignedMetadata(JSON.stringify({ purpose: { scope: "test" } }));

const anchor = new DohAnchor();
anchor.setDomainName("example.com");
ptx.setDohDetails(anchor);

const buffer = createPtxFileBuffer(ptx.serializeBinary());
fs.writeFileSync('test_credential.ptx', buffer);

console.log('Created test_credential.ptx');
