"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.PTX_MAGIC_HEADER = void 0;
const buffer_1 = require("buffer");
/**
 * The official 5-byte magic header for a PTX v1 file.
 * Represents: "PTX" (ASCII) + Version 1 (0x01) + Creator Signature (0xAB).
 */
exports.PTX_MAGIC_HEADER = buffer_1.Buffer.from([0x50, 0x54, 0x58, 0x01, 0xAB]);
