// package: ptx.v1
// file: ptx.proto

/* tslint:disable */
/* eslint-disable */

import * as jspb from "google-protobuf";

export class PtxFile extends jspb.Message {
    getTrustMethod(): TrustMethod;
    setTrustMethod(value: TrustMethod): PtxFile;

    hasProof(): boolean;
    clearProof(): void;
    getProof(): ZkProof | undefined;
    setProof(value?: ZkProof): PtxFile;
    getSignedMetadata(): string;
    setSignedMetadata(value: string): PtxFile;

    hasDohDetails(): boolean;
    clearDohDetails(): void;
    getDohDetails(): DohAnchor | undefined;
    setDohDetails(value?: DohAnchor): PtxFile;

    hasGistDetails(): boolean;
    clearGistDetails(): void;
    getGistDetails(): GistAnchor | undefined;
    setGistDetails(value?: GistAnchor): PtxFile;

    hasIssuerSignature(): boolean;
    clearIssuerSignature(): void;
    getIssuerSignature(): IssuerSignature | undefined;
    setIssuerSignature(value?: IssuerSignature): PtxFile;

    getAnchorCase(): PtxFile.AnchorCase;

    serializeBinary(): Uint8Array;
    toObject(includeInstance?: boolean): PtxFile.AsObject;
    static toObject(includeInstance: boolean, msg: PtxFile): PtxFile.AsObject;
    static extensions: { [key: number]: jspb.ExtensionFieldInfo<jspb.Message> };
    static extensionsBinary: { [key: number]: jspb.ExtensionFieldBinaryInfo<jspb.Message> };
    static serializeBinaryToWriter(message: PtxFile, writer: jspb.BinaryWriter): void;
    static deserializeBinary(bytes: Uint8Array): PtxFile;
    static deserializeBinaryFromReader(message: PtxFile, reader: jspb.BinaryReader): PtxFile;
}

export namespace PtxFile {
    export type AsObject = {
        trustMethod: TrustMethod,
        proof?: ZkProof.AsObject,
        signedMetadata: string,
        dohDetails?: DohAnchor.AsObject,
        gistDetails?: GistAnchor.AsObject,
        issuerSignature?: IssuerSignature.AsObject,
    }

    export enum AnchorCase {
        ANCHOR_NOT_SET = 0,
        DOH_DETAILS = 4,
        GIST_DETAILS = 5,
    }

}

export class ZkProof extends jspb.Message {
    getProofSystem(): ProofSystem;
    setProofSystem(value: ProofSystem): ZkProof;
    getVerificationKeyId(): string;
    setVerificationKeyId(value: string): ZkProof;
    getProofData(): Uint8Array | string;
    getProofData_asU8(): Uint8Array;
    getProofData_asB64(): string;
    setProofData(value: Uint8Array | string): ZkProof;

    serializeBinary(): Uint8Array;
    toObject(includeInstance?: boolean): ZkProof.AsObject;
    static toObject(includeInstance: boolean, msg: ZkProof): ZkProof.AsObject;
    static extensions: { [key: number]: jspb.ExtensionFieldInfo<jspb.Message> };
    static extensionsBinary: { [key: number]: jspb.ExtensionFieldBinaryInfo<jspb.Message> };
    static serializeBinaryToWriter(message: ZkProof, writer: jspb.BinaryWriter): void;
    static deserializeBinary(bytes: Uint8Array): ZkProof;
    static deserializeBinaryFromReader(message: ZkProof, reader: jspb.BinaryReader): ZkProof;
}

export namespace ZkProof {
    export type AsObject = {
        proofSystem: ProofSystem,
        verificationKeyId: string,
        proofData: Uint8Array | string,
    }
}

export class IssuerSignature extends jspb.Message {
    getSignatureAlgorithm(): string;
    setSignatureAlgorithm(value: string): IssuerSignature;
    getSignature(): Uint8Array | string;
    getSignature_asU8(): Uint8Array;
    getSignature_asB64(): string;
    setSignature(value: Uint8Array | string): IssuerSignature;
    clearCertificateChainList(): void;
    getCertificateChainList(): Array<Uint8Array | string>;
    getCertificateChainList_asU8(): Array<Uint8Array>;
    getCertificateChainList_asB64(): Array<string>;
    setCertificateChainList(value: Array<Uint8Array | string>): IssuerSignature;
    addCertificateChain(value: Uint8Array | string, index?: number): Uint8Array | string;

    serializeBinary(): Uint8Array;
    toObject(includeInstance?: boolean): IssuerSignature.AsObject;
    static toObject(includeInstance: boolean, msg: IssuerSignature): IssuerSignature.AsObject;
    static extensions: { [key: number]: jspb.ExtensionFieldInfo<jspb.Message> };
    static extensionsBinary: { [key: number]: jspb.ExtensionFieldBinaryInfo<jspb.Message> };
    static serializeBinaryToWriter(message: IssuerSignature, writer: jspb.BinaryWriter): void;
    static deserializeBinary(bytes: Uint8Array): IssuerSignature;
    static deserializeBinaryFromReader(message: IssuerSignature, reader: jspb.BinaryReader): IssuerSignature;
}

export namespace IssuerSignature {
    export type AsObject = {
        signatureAlgorithm: string,
        signature: Uint8Array | string,
        certificateChainList: Array<Uint8Array | string>,
    }
}

export class DohAnchor extends jspb.Message {
    getDomainName(): string;
    setDomainName(value: string): DohAnchor;

    serializeBinary(): Uint8Array;
    toObject(includeInstance?: boolean): DohAnchor.AsObject;
    static toObject(includeInstance: boolean, msg: DohAnchor): DohAnchor.AsObject;
    static extensions: { [key: number]: jspb.ExtensionFieldInfo<jspb.Message> };
    static extensionsBinary: { [key: number]: jspb.ExtensionFieldBinaryInfo<jspb.Message> };
    static serializeBinaryToWriter(message: DohAnchor, writer: jspb.BinaryWriter): void;
    static deserializeBinary(bytes: Uint8Array): DohAnchor;
    static deserializeBinaryFromReader(message: DohAnchor, reader: jspb.BinaryReader): DohAnchor;
}

export namespace DohAnchor {
    export type AsObject = {
        domainName: string,
    }
}

export class GistAnchor extends jspb.Message {
    getGistUrl(): string;
    setGistUrl(value: string): GistAnchor;

    serializeBinary(): Uint8Array;
    toObject(includeInstance?: boolean): GistAnchor.AsObject;
    static toObject(includeInstance: boolean, msg: GistAnchor): GistAnchor.AsObject;
    static extensions: { [key: number]: jspb.ExtensionFieldInfo<jspb.Message> };
    static extensionsBinary: { [key: number]: jspb.ExtensionFieldBinaryInfo<jspb.Message> };
    static serializeBinaryToWriter(message: GistAnchor, writer: jspb.BinaryWriter): void;
    static deserializeBinary(bytes: Uint8Array): GistAnchor;
    static deserializeBinaryFromReader(message: GistAnchor, reader: jspb.BinaryReader): GistAnchor;
}

export namespace GistAnchor {
    export type AsObject = {
        gistUrl: string,
    }
}

export enum TrustMethod {
    METHOD_UNSPECIFIED = 0,
    DOH = 1,
    GIST = 2,
}

export enum ProofSystem {
    SYSTEM_UNSPECIFIED = 0,
    GROTH16 = 1,
    PLONK = 2,
    STARK = 3,
}
