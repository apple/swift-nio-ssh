//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import NIOCore
import NIOFoundationCompat

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

// We only build this key exchange where MLKEM768 exists. On Apple platforms
// swift-crypto re-exports CryptoKit, and CryptoKit only has MLKEM768 in the
// 26 SDKs (Xcode 26 and later). We check the compiler version instead of the
// SDK, because Swift 6.2 first shipped with Xcode 26. (A Swift 6.2 toolchain
// used with an older SDK would still fail to build this.) Everywhere else
// (e.g. Linux) swift-crypto has its own MLKEM768.
#if !canImport(CryptoKit) || compiler(>=6.2)
/// Post-quantum hybrid key exchange: ML-KEM-768 (FIPS 203) with X25519.
///
/// The wire format and the key derivation follow OpenSSH 9.9's
/// `mlkem768x25519-sha256` and the IETF draft
/// `draft-kampanakis-curdle-ssh-pq-ke`:
///
///   * The client's init payload is one SSH string: the ML-KEM-768
///     encapsulation key (1184 bytes), then the X25519 public key (32 bytes).
///   * The server's reply payload is one SSH string: the ML-KEM-768
///     ciphertext (1088 bytes), then the X25519 public key (32 bytes).
///   * The shared secret is `K = SHA-256(MLKEM_SS || X25519_SS)`. It's
///     encoded as an SSH `string`, not as an `mpint` the way the ECDH
///     methods encode it. OpenSSH does the same in `kexmlkem768x25519.c`.
///   * The exchange hash is SHA-256.
///
/// `K` is a hash of both shared secrets: an attacker who breaks only one
/// of ML-KEM and X25519 still can't recover the session keys. ML-KEM is
/// there for quantum resistance, and X25519 is a well-studied classical
/// method. OpenSSH 9.9 combines them the same way (and this is an
/// intentional copy of that model).
@available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
struct MLKEM768X25519KeyExchange: EllipticCurveKeyExchangeProtocol {
    /// Size in bytes of an ML-KEM-768 encapsulation (public) key (FIPS 203, section 8)
    static var mlkemPublicKeySize: Int { 1184 }

    /// Size in bytes of an ML-KEM-768 ciphertext (FIPS 203, section 8)
    static var mlkemCiphertextSize: Int { 1088 }

    /// Size in bytes of an X25519 public key (RFC 7748, section 6.1)
    static var x25519PublicKeySize: Int { 32 }

    /// Which end we are, holding the client's ephemeral keys where they
    /// belong. Because the keys live in the `client` case there is nothing
    /// optional to unwrap, so being the wrong role is the only thing left to
    /// check. The server's ephemeral key is a local in
    /// `completeKeyExchangeServerSide`: it is made and used there.
    private enum Role {
        case client(x25519: Curve25519.KeyAgreement.PrivateKey, mlkem: MLKEM768.PrivateKey)
        case server

        var side: SSHKeyExchangeSide {
            switch self {
            case .client: return .client
            case .server: return .server
            }
        }
    }

    private let previousSessionIdentifier: ByteBuffer?
    private let role: Role

    init(ourRole: SSHConnectionRole, previousSessionIdentifier: ByteBuffer?) throws {
        self.previousSessionIdentifier = previousSessionIdentifier
        if ourRole.isClient {
            self.role = .client(
                x25519: Curve25519.KeyAgreement.PrivateKey(),
                mlkem: try MLKEM768.PrivateKey()
            )
        } else {
            self.role = .server
        }
    }

    static var keyExchangeAlgorithmNames: [Substring] {
        ["mlkem768x25519-sha256"]
    }

    // MARK: - Client side

    func initiateKeyExchangeClientSide(
        allocator: ByteBufferAllocator
    ) -> SSHMessage.KeyExchangeECDHInitMessage {
        guard case .client(let x25519, let mlkem) = self.role else {
            preconditionFailure("Only clients may initiate the client side key exchange!")
        }
        return .init(
            publicKey: Self.makeClientInitPayload(x25519: x25519, mlkem: mlkem, allocator: allocator)
        )
    }

    // The client's init payload: the ML-KEM-768 encapsulation key, then the
    // X25519 public key. We rebuild it from the keys each time we need it, so
    // initiateKeyExchangeClientSide doesn't have to store it.
    private static func makeClientInitPayload(
        x25519: Curve25519.KeyAgreement.PrivateKey,
        mlkem: MLKEM768.PrivateKey,
        allocator: ByteBufferAllocator
    ) -> ByteBuffer {
        var payload = allocator.buffer(capacity: Self.mlkemPublicKeySize + Self.x25519PublicKeySize)
        payload.writeBytes(mlkem.publicKey.rawRepresentation)
        payload.writeBytes(x25519.publicKey.rawRepresentation)
        return payload
    }

    func receiveServerKeyExchangePayload(
        serverKeyExchangeMessage message: SSHMessage.KeyExchangeECDHReplyMessage,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> KeyExchangeResult {
        guard case .client(let clientX25519PrivateKey, let clientMLKEMPrivateKey) = self.role else {
            preconditionFailure("Only clients may receive a server key exchange packet!")
        }
        let clientInitPayload = Self.makeClientInitPayload(
            x25519: clientX25519PrivateKey,
            mlkem: clientMLKEMPrivateKey,
            allocator: allocator
        )

        let serverReplyPayload = message.publicKey
        var replyBytes = serverReplyPayload
        guard
            let mlkemCiphertext = replyBytes.readBytes(length: Self.mlkemCiphertextSize),
            let serverX25519PublicKeyBytes = replyBytes.readBytes(length: Self.x25519PublicKeySize),
            replyBytes.readableBytes == 0
        else {
            throw NIOSSHError.invalidSSHMessage(
                reason: """
                    Invalid mlkem768x25519-sha256 reply payload: expected \
                    \(Self.mlkemCiphertextSize + Self.x25519PublicKeySize) bytes, \
                    got \(serverReplyPayload.readableBytes)
                    """
            )
        }

        let mlkemSharedSecret = try clientMLKEMPrivateKey.decapsulate(mlkemCiphertext)
        let serverX25519PublicKey = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: serverX25519PublicKeyBytes
        )
        // generatedSharedSecret, not sharedSecretFromKeyAgreement: it refuses
        // an all-zero secret, which is what a low-order point produces.
        let x25519SharedSecret = try clientX25519PrivateKey.generatedSharedSecret(
            with: serverX25519PublicKey
        )

        let sharedSecretDigest = Self.deriveHybridSharedSecret(
            mlkemSharedSecret: mlkemSharedSecret,
            x25519SharedSecret: x25519SharedSecret
        )

        let (kexResult, exchangeHash) = self.finalizeKeyExchange(
            sharedSecretDigest: sharedSecretDigest,
            clientInitPayload: clientInitPayload,
            serverReplyPayload: serverReplyPayload,
            initialExchangeBytes: &initialExchangeBytes,
            serverHostKey: message.hostKey,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )

        guard message.hostKey.isValidSignature(message.signature, for: exchangeHash) else {
            throw NIOSSHError.invalidExchangeHashSignature
        }

        return kexResult
    }

    // MARK: - Server side

    func completeKeyExchangeServerSide(
        clientKeyExchangeMessage message: SSHMessage.KeyExchangeECDHInitMessage,
        serverHostKey: NIOSSHPrivateKey,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> (KeyExchangeResult, SSHMessage.KeyExchangeECDHReplyMessage) {
        guard case .server = self.role else {
            preconditionFailure("Only servers may receive a client key exchange packet!")
        }

        let clientInitPayload = message.publicKey
        var initBytes = clientInitPayload
        guard
            let mlkemPublicKeyBytes = initBytes.readBytes(length: Self.mlkemPublicKeySize),
            let clientX25519PublicKeyBytes = initBytes.readBytes(length: Self.x25519PublicKeySize),
            initBytes.readableBytes == 0
        else {
            throw NIOSSHError.invalidSSHMessage(
                reason: """
                    Invalid mlkem768x25519-sha256 init payload: expected \
                    \(Self.mlkemPublicKeySize + Self.x25519PublicKeySize) bytes, \
                    got \(clientInitPayload.readableBytes)
                    """
            )
        }

        let serverX25519PrivateKey = Curve25519.KeyAgreement.PrivateKey()

        let mlkemPublicKey = try MLKEM768.PublicKey(rawRepresentation: mlkemPublicKeyBytes)
        let encapsulation = try mlkemPublicKey.encapsulate()
        let mlkemSharedSecret = encapsulation.sharedSecret
        let mlkemCiphertext = encapsulation.encapsulated

        let clientX25519PublicKey = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: clientX25519PublicKeyBytes
        )
        // generatedSharedSecret, not sharedSecretFromKeyAgreement: it refuses
        // an all-zero secret, which is what a low-order point produces.
        let x25519SharedSecret = try serverX25519PrivateKey.generatedSharedSecret(
            with: clientX25519PublicKey
        )

        let sharedSecretDigest = Self.deriveHybridSharedSecret(
            mlkemSharedSecret: mlkemSharedSecret,
            x25519SharedSecret: x25519SharedSecret
        )

        // This is our own ciphertext, so a wrong length here is our bug.
        precondition(
            mlkemCiphertext.count == Self.mlkemCiphertextSize,
            "ML-KEM-768 encapsulation produced \(mlkemCiphertext.count) bytes, expected \(Self.mlkemCiphertextSize)"
        )

        var replyPayload = allocator.buffer(capacity: Self.mlkemCiphertextSize + Self.x25519PublicKeySize)
        replyPayload.writeBytes(mlkemCiphertext)
        replyPayload.writeBytes(serverX25519PrivateKey.publicKey.rawRepresentation)

        let (kexResult, exchangeHash) = self.finalizeKeyExchange(
            sharedSecretDigest: sharedSecretDigest,
            clientInitPayload: clientInitPayload,
            serverReplyPayload: replyPayload,
            initialExchangeBytes: &initialExchangeBytes,
            serverHostKey: serverHostKey.publicKey,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )

        let exchangeHashSignature = try serverHostKey.sign(digest: exchangeHash)
        let responseMessage = SSHMessage.KeyExchangeECDHReplyMessage(
            hostKey: serverHostKey.publicKey,
            publicKey: replyPayload,
            signature: exchangeHashSignature
        )

        return (kexResult, responseMessage)
    }

    // MARK: - Hybrid secret derivation

    /// `K = SHA-256(MLKEM_SS || X25519_SS)`. Per the IETF draft, hashing the
    /// two secrets avoids domain separation problems. It also gives `K` a
    /// fixed length, so the key derivation after it works the same as in the
    /// other SHA-256 key exchange methods.
    private static func deriveHybridSharedSecret(
        mlkemSharedSecret: SymmetricKey,
        x25519SharedSecret: SharedSecret
    ) -> SHA256.Digest {
        var hasher = SHA256()
        mlkemSharedSecret.withUnsafeBytes { hasher.update(bufferPointer: $0) }
        x25519SharedSecret.withUnsafeBytes { hasher.update(bufferPointer: $0) }
        return hasher.finalize()
    }

    // MARK: - Exchange hash and session keys

    private func finalizeKeyExchange(
        sharedSecretDigest: SHA256.Digest,
        clientInitPayload: ByteBuffer,
        serverReplyPayload: ByteBuffer,
        initialExchangeBytes: inout ByteBuffer,
        serverHostKey: NIOSSHPublicKey,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) -> (KeyExchangeResult, SHA256.Digest) {
        initialExchangeBytes.writeCompositeSSHString {
            $0.writeSSHHostKey(serverHostKey)
        }

        // Both sides hash the client's init payload, then the server's reply.
        // That's the order in the IETF draft and in OpenSSH 9.9.
        initialExchangeBytes.writeCompositeSSHString { $0.writeImmutableBuffer(clientInitPayload) }
        initialExchangeBytes.writeCompositeSSHString { $0.writeImmutableBuffer(serverReplyPayload) }

        var hasher = SHA256()
        hasher.update(data: initialExchangeBytes.readableBytesView)
        hasher.updateAsSSHString(sharedSecret: sharedSecretDigest)

        let exchangeHash = hasher.finalize()

        let sessionID: ByteBuffer
        if let previousSessionIdentifier = self.previousSessionIdentifier {
            sessionID = previousSessionIdentifier
        } else {
            var hashBytes = allocator.buffer(capacity: SHA256.Digest.byteCount)
            hashBytes.writeContiguousBytes(exchangeHash)
            sessionID = hashBytes
        }

        // This method encodes K as an SSH string. Everything after that is the
        // RFC 4253 section 7.2 derivation, which every method shares.
        let keys = SSHKeyDerivation<SHA256>(
            exchangeHash: exchangeHash,
            sessionID: sessionID
        ) {
            $0.updateAsSSHString(sharedSecret: sharedSecretDigest)
        }
        .sessionKeys(side: self.role.side, expectedKeySizes: expectedKeySizes)

        return (KeyExchangeResult(sessionID: sessionID, keys: keys), exchangeHash)
    }
}
#endif
