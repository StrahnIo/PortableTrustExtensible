"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.PTX_MAGIC_HEADER = void 0;
exports.createPtxFileBuffer = createPtxFileBuffer;
exports.parsePtxFileBuffer = parsePtxFileBuffer;
const buffer_1 = require("buffer");
// ===================================================================
//                        UPDATED CONSTANT
// ===================================================================
/**
 * The official 5-byte magic header for a PTX v1 file.
 * Represents: "PTX" (ASCII) + Version 1 (0x01) + Creator Signature (0xAB).
 */
exports.PTX_MAGIC_HEADER = buffer_1.Buffer.from([0x50, 0x54, 0x58, 0x01, 0xAB]);
// ===================================================================
//                   FUNCTIONS
// ===================================================================
/**
 * Prepends the PTX magic header to a serialized Protobuf message.
 *
 * @param serializedProto - The Uint8Array containing the serialized PtxFile message.
 * @returns A Node.js Buffer containing the complete file content (header + data).
 */
function createPtxFileBuffer(serializedProto) {
    return buffer_1.Buffer.concat([exports.PTX_MAGIC_HEADER, serializedProto]);
}
/**
 * Verifies the PTX magic header and extracts the Protobuf payload.
 *
 * @param fileBuffer - The complete file content as a Node.js Buffer.
 * @returns A Buffer containing only the serialized Protobuf message.
 * @throws {Error} if the file is too short or the magic header is incorrect.
 */
function parsePtxFileBuffer(fileBuffer) {
    const headerLength = exports.PTX_MAGIC_HEADER.length;
    if (fileBuffer.length < headerLength) {
        throw new Error(`Invalid PTX file: file is too short. Expected at least ${headerLength} bytes, got ${fileBuffer.length}.`);
    }
    const headerFromFile = fileBuffer.subarray(0, headerLength);
    if (!exports.PTX_MAGIC_HEADER.equals(headerFromFile)) {
        throw new Error(`Invalid PTX file: incorrect magic header. Expected "${exports.PTX_MAGIC_HEADER.toString('hex')}" but got "${headerFromFile.toString('hex')}".`);
    }
    return fileBuffer.subarray(headerLength);
}
