import { PtxFile, TrustMethod } from "../src/ptx_pb";
import { createPtxFileBuffer, parsePtxFileBuffer } from "../src/utils";

const ptxMessage = new PtxFile();
ptxMessage.setTrustMethod(TrustMethod.DOH);
const serializedProto = ptxMessage.serializeBinary();

const finalFileBuffer = createPtxFileBuffer(serializedProto);
console.log('Final .ptx file buffer created:');

console.log(finalFileBuffer);

try {
    const protoPayload = parsePtxFileBuffer(finalFileBuffer);
    console.log('\nSuccessfully verified header (including signature) and stripped it.');

    const recoveredMessage = PtxFile.deserializeBinary(protoPayload);
    console.log('Deserialization successful!');
    console.log('Recovered Trust Method:', recoveredMessage.getTrustMethod());

} catch (error) {
    console.error('An error occurred:', error);
}