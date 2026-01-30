import { Buffer } from 'buffer';

/**
 * The official 5-byte magic header for a PTX v1 file.
 * Represents: "PTX" (ASCII) + Version 1 (0x01) + Creator Signature (0xAB).
 */
export const PTX_MAGIC_HEADER = Buffer.from([0x50, 0x54, 0x58, 0x01, 0xAB]);