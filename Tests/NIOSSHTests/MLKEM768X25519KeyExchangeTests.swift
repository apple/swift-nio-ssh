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
import XCTest

@testable import NIOSSH

// Same check as MLKEM768X25519KeyExchange.swift (see the comment there)
#if !canImport(CryptoKit) || compiler(>=6.2)
@available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
final class MLKEM768X25519KeyExchangeTests: XCTestCase {
    private static let keySizes = AES128GCMOpenSSHTransportProtection.keySizes

    private func makeServer(previousSessionIdentifier: ByteBuffer? = nil) throws -> MLKEM768X25519KeyExchange {
        try MLKEM768X25519KeyExchange(
            ourRole: .server([.init(ed25519Key: .init())]),
            previousSessionIdentifier: previousSessionIdentifier
        )
    }

    private func makeClient(previousSessionIdentifier: ByteBuffer? = nil) throws -> MLKEM768X25519KeyExchange {
        try MLKEM768X25519KeyExchange(
            ourRole: .client,
            previousSessionIdentifier: previousSessionIdentifier
        )
    }

    // MARK: - Round trip

    func testReusesPreviousSessionIdentifier() throws {
        var previousSessionIdentifier = ByteBufferAllocator().buffer(capacity: 32)
        previousSessionIdentifier.writeBytes(0..<32)

        let server = try self.makeServer(previousSessionIdentifier: previousSessionIdentifier)
        let client = try self.makeClient(previousSessionIdentifier: previousSessionIdentifier)
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 4096)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())

        // The client's init payload is the ML-KEM-768 public key (1184 bytes),
        // then the X25519 public key (32 bytes), as in OpenSSH 9.9.
        XCTAssertEqual(
            clientMessage.publicKey.readableBytes,
            MLKEM768X25519KeyExchange.mlkemPublicKeySize + MLKEM768X25519KeyExchange.x25519PublicKeySize
        )

        let (serverKeys, serverResponse) = try server.completeKeyExchangeServerSide(
            clientKeyExchangeMessage: clientMessage,
            serverHostKey: serverHostKey,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: ByteBufferAllocator(),
            expectedKeySizes: Self.keySizes
        )

        // The server's reply payload is the ML-KEM-768 ciphertext (1088 bytes),
        // then the X25519 public key (32 bytes).
        XCTAssertEqual(
            serverResponse.publicKey.readableBytes,
            MLKEM768X25519KeyExchange.mlkemCiphertextSize + MLKEM768X25519KeyExchange.x25519PublicKeySize
        )

        initialExchangeBytes.clear()

        let clientKeys = try client.receiveServerKeyExchangePayload(
            serverKeyExchangeMessage: serverResponse,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: ByteBufferAllocator(),
            expectedKeySizes: Self.keySizes
        )

        assertKeyExchangeAgreed(serverKeys, clientKeys)
        XCTAssertEqual(serverKeys.sessionID, previousSessionIdentifier)
    }

    // MARK: - Agreement with OpenSSH

    // OpenSSH puts K into the exchange hash and the key derivation as an SSH
    // string (a 4-byte length, then the 32 digest bytes). A round trip uses our
    // code on both ends, so it passes with any encoding of K. Here we act as
    // the OpenSSH server: we build the exchange hash and the session keys the
    // way OpenSSH does and check that the client derives the same values.
    // OpenSSH encodes K in kexmlkem768x25519.c, builds H in kexgen.c, and
    // derives the keys in kex.c:
    //
    // https://github.com/openssh/openssh-portable/blob/ebdaacf4907033af1cbf1fef593436081dcd67a7/kexmlkem768x25519.c#L152-L156
    // https://github.com/openssh/openssh-portable/blob/ebdaacf4907033af1cbf1fef593436081dcd67a7/kexgen.c#L67-L79
    // https://github.com/openssh/openssh-portable/blob/ebdaacf4907033af1cbf1fef593436081dcd67a7/kex.c#L1087-L1093
    private func assertClientMatchesOpenSSH(
        previousSessionIdentifier: ByteBuffer? = nil,
        keySizes: ExpectedKeySizes,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let client = try self.makeClient(previousSessionIdentifier: previousSessionIdentifier)
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())

        // Stand-in for V_C, V_S, I_C and I_S, which the state machine writes
        // before the key exchange runs. (Any bytes will work.)
        let transcriptStart = sshString("SSH-2.0-client".utf8) + sshString("SSH-2.0-server".utf8)

        let clientInit = Array(
            client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator()).publicKey.readableBytesView
        )
        let clientMLKEMKey = try MLKEM768.PublicKey(
            rawRepresentation: clientInit.prefix(MLKEM768X25519KeyExchange.mlkemPublicKeySize)
        )
        let clientX25519Key = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: clientInit.suffix(MLKEM768X25519KeyExchange.x25519PublicKeySize)
        )

        // The mpint and string encodings of K are the same unless K's first
        // byte has its high bit set (or is zero). So we keep making new server
        // keys until K's high bit is set, which happens about half the time.
        var k: [UInt8] = []
        var serverReply: [UInt8] = []
        for _ in 0..<64 {
            let serverX25519Key = Curve25519.KeyAgreement.PrivateKey()
            let encapsulation = try clientMLKEMKey.encapsulate()
            let x25519SharedSecret = try serverX25519Key.sharedSecretFromKeyAgreement(with: clientX25519Key)

            var hasher = SHA256()
            encapsulation.sharedSecret.withUnsafeBytes { hasher.update(bufferPointer: $0) }
            x25519SharedSecret.withUnsafeBytes { hasher.update(bufferPointer: $0) }
            k = Array(hasher.finalize())
            serverReply = Array(encapsulation.encapsulated) + Array(serverX25519Key.publicKey.rawRepresentation)

            if k[0] & 0x80 != 0 {
                break
            }
        }
        guard k[0] & 0x80 != 0 else {
            XCTFail("K's high bit was clear in all 64 tries", file: file, line: line)
            return
        }

        var hostKeyBlob = ByteBufferAllocator().buffer(capacity: 128)
        hostKeyBlob.writeSSHHostKey(serverHostKey.publicKey)

        // H = HASH(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
        var exchangeHashInput = transcriptStart
        exchangeHashInput += sshString(hostKeyBlob.readableBytesView)
        exchangeHashInput += sshString(clientInit)
        exchangeHashInput += sshString(serverReply)
        exchangeHashInput += sshString(k)
        let exchangeHash = SHA256.hash(data: exchangeHashInput)

        let replyMessage = SSHMessage.KeyExchangeECDHReplyMessage(
            hostKey: serverHostKey.publicKey,
            publicKey: ByteBuffer(bytes: serverReply),
            signature: try serverHostKey.sign(digest: exchangeHash)
        )

        // If the client hashes K some other way, its H won't match ours, so the
        // client throws invalidExchangeHashSignature here.
        var initialExchangeBytes = ByteBuffer(bytes: transcriptStart)
        let clientKeys = try client.receiveServerKeyExchangePayload(
            serverKeyExchangeMessage: replyMessage,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: ByteBufferAllocator(),
            expectedKeySizes: keySizes
        )

        // RFC 4253 section 7.2, with K as a string again:
        //   K1 = HASH(K || H || letter || session_id)
        //   K2 = HASH(K || H || K1), K3 = HASH(K || H || K1 || K2), ...
        //   key = (K1 || K2 || K3 || ...) truncated to the size wanted
        // The session ID is H for a first key exchange, and the original H on
        // a rekey.
        let sessionID = previousSessionIdentifier ?? ByteBuffer(bytes: exchangeHash)
        func expectedKey(_ letter: Unicode.Scalar, size: Int) -> [UInt8] {
            var hasher = SHA256()
            hasher.update(data: sshString(k))
            hasher.update(data: Array(exchangeHash))
            hasher.update(data: [UInt8(ascii: letter)])
            hasher.update(data: Array(sessionID.readableBytesView))
            var out = Array(hasher.finalize())

            while out.count < size {
                var extend = SHA256()
                extend.update(data: sshString(k))
                extend.update(data: Array(exchangeHash))
                extend.update(data: out)
                out.append(contentsOf: extend.finalize())
            }

            return Array(out.prefix(size))
        }

        let keys = clientKeys.keys
        XCTAssertEqual(clientKeys.sessionID, sessionID, file: file, line: line)
        XCTAssertEqual(keys.initialOutboundIV, expectedKey("A", size: keySizes.ivSize), file: file, line: line)
        XCTAssertEqual(keys.initialInboundIV, expectedKey("B", size: keySizes.ivSize), file: file, line: line)
        XCTAssertEqual(
            keys.outboundEncryptionKey,
            SymmetricKey(data: expectedKey("C", size: keySizes.encryptionKeySize)),
            file: file,
            line: line
        )
        XCTAssertEqual(
            keys.inboundEncryptionKey,
            SymmetricKey(data: expectedKey("D", size: keySizes.encryptionKeySize)),
            file: file,
            line: line
        )
        XCTAssertEqual(
            keys.outboundMACKey,
            SymmetricKey(data: expectedKey("E", size: keySizes.macKeySize)),
            file: file,
            line: line
        )
        XCTAssertEqual(
            keys.inboundMACKey,
            SymmetricKey(data: expectedKey("F", size: keySizes.macKeySize)),
            file: file,
            line: line
        )
    }

    func testClientMatchesOpenSSHWhenKHasHighBitSet() throws {
        try self.assertClientMatchesOpenSSH(keySizes: Self.keySizes)
    }

    /// A rekey is the only time the session ID differs from `H`, so it's the
    /// only thing that can catch the key derivation hashing `H` where RFC 4253
    /// says `session_id`.
    func testClientMatchesOpenSSHOnARekey() throws {
        var previousSessionIdentifier = ByteBufferAllocator().buffer(capacity: 32)
        previousSessionIdentifier.writeBytes((0..<32).map { UInt8($0) ^ 0xA5 })

        try self.assertClientMatchesOpenSSH(
            previousSessionIdentifier: previousSessionIdentifier,
            keySizes: Self.keySizes
        )
    }

    /// Every key size we ship fits in one SHA-256 digest, so nothing else
    /// reaches the `K2 = HASH(K || H || K1)` extension in RFC 4253 section 7.2.
    func testClientMatchesOpenSSHForKeysLongerThanOneDigest() throws {
        try self.assertClientMatchesOpenSSH(
            keySizes: ExpectedKeySizes(ivSize: 40, encryptionKeySize: 64, macKeySize: 100)
        )
    }

    // MARK: - The exchange hash signature is checked

    func testWeValidateTheExchangeHash() throws {
        let server = try self.makeServer()
        let client = try self.makeClient()
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 4096)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        var (_, serverResponse) = try assertNoThrowWithValue(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: clientMessage,
                serverHostKey: serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: Self.keySizes
            )
        )

        initialExchangeBytes.clear()

        // The server signed the exchange hash. Sign something else instead.
        serverResponse.signature = try assertNoThrowWithValue(
            serverHostKey.sign(digest: SHA256.hash(data: [1, 2, 3, 4, 5]))
        )

        XCTAssertThrowsError(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: serverResponse,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: Self.keySizes
            )
        ) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .invalidExchangeHashSignature)
        }
    }

    // MARK: - Payload lengths

    private func assertServerRejectsInitPayload(
        _ bytes: [UInt8],
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let server = try self.makeServer()
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())
        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 4096)

        XCTAssertThrowsError(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: .init(publicKey: ByteBuffer(bytes: bytes)),
                serverHostKey: serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: Self.keySizes
            ),
            file: file,
            line: line
        ) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .invalidSSHMessage, file: file, line: line)
        }
    }

    func testRejectsTruncatedClientInit() throws {
        try self.assertServerRejectsInitPayload([UInt8](repeating: 0, count: 100))
    }

    /// One byte too many has to be refused too: the init payload is the whole
    /// SSH string, so a trailing byte is a malformed message, not padding.
    func testRejectsOverlongClientInit() throws {
        let overlong = MLKEM768X25519KeyExchange.mlkemPublicKeySize
            + MLKEM768X25519KeyExchange.x25519PublicKeySize + 1
        try self.assertServerRejectsInitPayload([UInt8](repeating: 0, count: overlong))
    }

    private func assertClientRejectsReplyPayload(
        _ bytes: [UInt8],
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let client = try self.makeClient()
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())
        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 4096)

        _ = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let replyMessage = SSHMessage.KeyExchangeECDHReplyMessage(
            hostKey: serverHostKey.publicKey,
            publicKey: ByteBuffer(bytes: bytes),
            signature: try serverHostKey.sign(digest: SHA256.hash(data: [0]))
        )

        XCTAssertThrowsError(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: replyMessage,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: Self.keySizes
            ),
            file: file,
            line: line
        ) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .invalidSSHMessage, file: file, line: line)
        }
    }

    func testRejectsTruncatedServerReply() throws {
        try self.assertClientRejectsReplyPayload([UInt8](repeating: 0, count: 100))
    }

    func testRejectsOverlongServerReply() throws {
        let overlong = MLKEM768X25519KeyExchange.mlkemCiphertextSize
            + MLKEM768X25519KeyExchange.x25519PublicKeySize + 1
        try self.assertClientRejectsReplyPayload([UInt8](repeating: 0, count: overlong))
    }

    // MARK: - A low-order X25519 contribution must be refused

    /// A low-order X25519 public key. X25519 against a point of small order
    /// yields an all-zero shared secret, and the backends disagree about what
    /// to do with it: CryptoKit throws, and so does swift-crypto on Linux from
    /// 4.0.0, but swift-crypto 3.15.1 on Linux returns the all-zero secret
    /// (measured for the all-zero and one points, both order-8 points, and
    /// p-1, p and p+1).
    ///
    /// So this method asks for the check rather than relying on the primitive,
    /// the same way `curve25519-sha256` does. If a low-order point were
    /// accepted, X25519 would contribute a value the peer already knows and
    /// `K` would depend on ML-KEM alone, which removes the one property the
    /// hybrid exists to provide.
    private static let lowOrderX25519PublicKey = [UInt8](repeating: 0, count: 32)

    func testServerRefusesALowOrderClientX25519Key() throws {
        let server = try self.makeServer()
        let client = try self.makeClient()

        // Keep the client's real ML-KEM public key and replace only the X25519
        // half, so the only thing wrong with this init is the point.
        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        var clientPayload = clientMessage.publicKey
        guard
            let mlkemHalf = clientPayload.readBytes(length: MLKEM768X25519KeyExchange.mlkemPublicKeySize)
        else {
            return XCTFail("the client's init payload was shorter than an ML-KEM public key")
        }

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 4096)
        XCTAssertThrowsError(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: .init(
                    publicKey: ByteBuffer(bytes: mlkemHalf + Self.lowOrderX25519PublicKey)
                ),
                serverHostKey: NIOSSHPrivateKey(ed25519Key: .init()),
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: Self.keySizes
            ),
            "the server derived session keys from a low-order X25519 point"
        )
    }

    func testClientRefusesALowOrderServerX25519Key() throws {
        let server = try self.makeServer()
        let client = try self.makeClient()
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())
        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 4096)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let (_, serverResponse) = try server.completeKeyExchangeServerSide(
            clientKeyExchangeMessage: clientMessage,
            serverHostKey: serverHostKey,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: ByteBufferAllocator(),
            expectedKeySizes: Self.keySizes
        )

        // Keep the real ML-KEM ciphertext, replace only the X25519 half.
        var replyPayload = serverResponse.publicKey
        guard
            let ciphertextHalf = replyPayload.readBytes(length: MLKEM768X25519KeyExchange.mlkemCiphertextSize)
        else {
            return XCTFail("the server's reply payload was shorter than an ML-KEM ciphertext")
        }

        var tamperedResponse = serverResponse
        tamperedResponse.publicKey = ByteBuffer(bytes: ciphertextHalf + Self.lowOrderX25519PublicKey)

        initialExchangeBytes.clear()
        XCTAssertThrowsError(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: tamperedResponse,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: Self.keySizes
            )
        ) { error in
            // Tampering with the payload also invalidates the signature, so
            // "it threw" proves nothing on its own. The point has to be refused
            // BEFORE the exchange hash is signed over, otherwise the all-zero
            // secret was accepted and only the tampering was noticed.
            if let sshError = error as? NIOSSHError, sshError.type == .invalidExchangeHashSignature {
                XCTFail("the low-order point was accepted; only the signature check refused this exchange")
            }
        }
    }

    // MARK: - Algorithm name

    func testAlgorithmName() {
        XCTAssertEqual(MLKEM768X25519KeyExchange.keyExchangeAlgorithmNames, ["mlkem768x25519-sha256"])
    }
}
#endif
