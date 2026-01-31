import { Buffer } from 'buffer';
/**
 * The official 5-byte magic header for a PTX v1 file.
 * Represents: "PTX" (ASCII) + Version 1 (0x01) + Creator Signature (0xAB).
 */
export declare const PTX_MAGIC_HEADER: Buffer<ArrayBuffer>;
