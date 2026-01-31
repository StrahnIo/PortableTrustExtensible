import { Buffer } from 'buffer';
/**
 * The official 5-byte magic header for a PTX v1 file.
 * Represents: "PTX" (ASCII) + Version 1 (0x01) + Creator Signature (0xAB).
 */
export declare const PTX_MAGIC_HEADER: Buffer<ArrayBuffer>;
/**
 * Prepends the PTX magic header to a serialized Protobuf message.
 *
 * @param serializedProto - The Uint8Array containing the serialized PtxFile message.
 * @returns A Node.js Buffer containing the complete file content (header + data).
 */
export declare function createPtxFileBuffer(serializedProto: Uint8Array): Buffer;
/**
 * Verifies the PTX magic header and extracts the Protobuf payload.
 *
 * @param fileBuffer - The complete file content as a Node.js Buffer.
 * @returns A Buffer containing only the serialized Protobuf message.
 * @throws {Error} if the file is too short or the magic header is incorrect.
 */
export declare function parsePtxFileBuffer(fileBuffer: Buffer): Buffer;
