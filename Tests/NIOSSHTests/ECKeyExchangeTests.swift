//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2019 Apple Inc. and the SwiftNIO project authors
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

final class KeyExchangeTests: XCTestCase {
    private func keyExchangeFailed(_ first: KeyExchangeResult, _ second: KeyExchangeResult) {
        // If key exchange fails, we assert that no secrets match. This is a slightly excessive test, but it'll probably be fine.
        XCTAssertNotEqual(first.sessionID, second.sessionID)
        XCTAssertNotEqual(first.keys.initialInboundIV, second.keys.initialOutboundIV)
        XCTAssertNotEqual(first.keys.initialOutboundIV, second.keys.initialInboundIV)
        XCTAssertNotEqual(first.keys.inboundEncryptionKey, second.keys.outboundEncryptionKey)
        XCTAssertNotEqual(first.keys.outboundEncryptionKey, second.keys.inboundEncryptionKey)
        XCTAssertNotEqual(first.keys.inboundMACKey, second.keys.outboundMACKey)
        XCTAssertNotEqual(first.keys.outboundMACKey, second.keys.inboundMACKey)
    }

    func testBasicSuccessfulKeyExchangeNoPreviousSessionCurve25519() throws {
        try self.basicSuccessfulKeyExchangeNoPreviousSession(Curve25519.KeyAgreement.PrivateKey.self)
    }

    func testBasicSuccessfulKeyExchangeNoPreviousSessionP256() throws {
        try self.basicSuccessfulKeyExchangeNoPreviousSession(P256.KeyAgreement.PrivateKey.self)
    }

    func testBasicSuccessfulKeyExchangeNoPreviousSessionP384() throws {
        try self.basicSuccessfulKeyExchangeNoPreviousSession(P384.KeyAgreement.PrivateKey.self)
    }

    func testBasicSuccessfulKeyExchangeNoPreviousSessionP521() throws {
        try self.basicSuccessfulKeyExchangeNoPreviousSession(P521.KeyAgreement.PrivateKey.self)
    }

    private func basicSuccessfulKeyExchangeNoPreviousSession<KeyType: ECDHCompatiblePrivateKey>(
        _: KeyType.Type = KeyType.self
    ) throws {
        var server = EllipticCurveKeyExchange<KeyType>(
            ourRole: .server([.init(ed25519Key: .init())]),
            previousSessionIdentifier: nil
        )
        var client = EllipticCurveKeyExchange<KeyType>(ourRole: .client, previousSessionIdentifier: nil)
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 1024)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let (serverKeys, serverResponse) = try assertNoThrowWithValue(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: clientMessage,
                serverHostKey: serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        initialExchangeBytes.clear()

        let clientKeys = try assertNoThrowWithValue(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: serverResponse,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        // Check we agree on the session ID and the keys.
        assertKeyExchangeAgreed(serverKeys, clientKeys)
    }

    func testBasicSuccessfulKeyExchangeWithPreviousSessionCurve25519() throws {
        try self.basicSuccessfulKeyExchangeWithPreviousSession(Curve25519.KeyAgreement.PrivateKey.self)
    }

    func testBasicSuccessfulKeyExchangeWithPreviousSessionP256() throws {
        try self.basicSuccessfulKeyExchangeWithPreviousSession(P256.KeyAgreement.PrivateKey.self)
    }

    func testBasicSuccessfulKeyExchangeWithPreviousSessionP384() throws {
        try self.basicSuccessfulKeyExchangeWithPreviousSession(P384.KeyAgreement.PrivateKey.self)
    }

    func testBasicSuccessfulKeyExchangeWithPreviousSessionP521() throws {
        try self.basicSuccessfulKeyExchangeWithPreviousSession(P521.KeyAgreement.PrivateKey.self)
    }

    func basicSuccessfulKeyExchangeWithPreviousSession<KeyType: ECDHCompatiblePrivateKey>(
        _: KeyType.Type = KeyType.self
    ) throws {
        var previousSessionIdentifier = ByteBufferAllocator().buffer(capacity: 1024)
        previousSessionIdentifier.writeBytes(0...255)

        var server = EllipticCurveKeyExchange<KeyType>(
            ourRole: .server([.init(ed25519Key: .init())]),
            previousSessionIdentifier: previousSessionIdentifier
        )
        var client = EllipticCurveKeyExchange<KeyType>(
            ourRole: .client,
            previousSessionIdentifier: previousSessionIdentifier
        )
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 1024)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let (serverKeys, serverResponse) = try assertNoThrowWithValue(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: clientMessage,
                serverHostKey: serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        initialExchangeBytes.clear()

        let clientKeys = try assertNoThrowWithValue(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: serverResponse,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        // Check we agree on the session ID and the keys.
        assertKeyExchangeAgreed(serverKeys, clientKeys)
    }

    func testKeyExchangeWithECDSAP256Signatures() throws {
        var server = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .server([.init(ed25519Key: .init())]),
            previousSessionIdentifier: nil
        )
        var client = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .client,
            previousSessionIdentifier: nil
        )
        let serverHostKey = NIOSSHPrivateKey(p256Key: .init())

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 1024)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let (serverKeys, serverResponse) = try assertNoThrowWithValue(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: clientMessage,
                serverHostKey: serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        initialExchangeBytes.clear()

        let clientKeys = try assertNoThrowWithValue(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: serverResponse,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        // Check we agree on the session ID and the keys.
        assertKeyExchangeAgreed(serverKeys, clientKeys)
    }

    func testKeyExchangeWithECDSAP384Signatures() throws {
        var server = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .server([.init(ed25519Key: .init())]),
            previousSessionIdentifier: nil
        )
        var client = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .client,
            previousSessionIdentifier: nil
        )
        let serverHostKey = NIOSSHPrivateKey(p384Key: .init())

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 1024)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let (serverKeys, serverResponse) = try assertNoThrowWithValue(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: clientMessage,
                serverHostKey: serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        initialExchangeBytes.clear()

        let clientKeys = try assertNoThrowWithValue(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: serverResponse,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        // Check we agree on the session ID and the keys.
        assertKeyExchangeAgreed(serverKeys, clientKeys)
    }

    func testKeyExchangeWithECDSAP521Signatures() throws {
        var server = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .server([.init(ed25519Key: .init())]),
            previousSessionIdentifier: nil
        )
        var client = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .client,
            previousSessionIdentifier: nil
        )
        let serverHostKey = NIOSSHPrivateKey(p521Key: .init())

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 1024)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let (serverKeys, serverResponse) = try assertNoThrowWithValue(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: clientMessage,
                serverHostKey: serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        initialExchangeBytes.clear()

        let clientKeys = try assertNoThrowWithValue(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: serverResponse,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        // Check we agree on the session ID and the keys.
        assertKeyExchangeAgreed(serverKeys, clientKeys)
    }

    func testBasicSuccessfulKeyExchangeWithWiderKeys() throws {
        var server = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .server([.init(ed25519Key: .init())]),
            previousSessionIdentifier: nil
        )
        var client = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .client,
            previousSessionIdentifier: nil
        )
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 1024)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let (serverKeys, serverResponse) = try assertNoThrowWithValue(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: clientMessage,
                serverHostKey: serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES256GCMOpenSSHTransportProtection.keySizes
            )
        )

        initialExchangeBytes.clear()

        let clientKeys = try assertNoThrowWithValue(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: serverResponse,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES256GCMOpenSSHTransportProtection.keySizes
            )
        )

        // Check we agree on the session ID and the keys.
        assertKeyExchangeAgreed(serverKeys, clientKeys)
    }

    func testDisagreeingOnInitialExchangeBytesLeadsToFailedKeyExchange() throws {
        var server = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .server([.init(ed25519Key: .init())]),
            previousSessionIdentifier: nil
        )
        var client = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .client,
            previousSessionIdentifier: nil
        )
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())

        var serverInitialBytes = ByteBufferAllocator().buffer(capacity: 1024)
        var clientInitialBytes = serverInitialBytes

        serverInitialBytes.writeBytes(0..<128)
        clientInitialBytes.writeBytes(1..<129)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let (_, serverResponse) = try assertNoThrowWithValue(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: clientMessage,
                serverHostKey: serverHostKey,
                initialExchangeBytes: &serverInitialBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        XCTAssertThrowsError(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: serverResponse,
                initialExchangeBytes: &clientInitialBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        ) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .invalidExchangeHashSignature)
        }
    }

    func testWeValidateTheExchangeHash() throws {
        var server = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .server([.init(ed25519Key: .init())]),
            previousSessionIdentifier: nil
        )
        var client = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .client,
            previousSessionIdentifier: nil
        )
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())

        var initialExchangeBytes = ByteBufferAllocator().buffer(capacity: 1024)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        var (_, serverResponse) = try assertNoThrowWithValue(
            try server.completeKeyExchangeServerSide(
                clientKeyExchangeMessage: clientMessage,
                serverHostKey: serverHostKey,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        )

        initialExchangeBytes.clear()

        // Ok, the server has sent a signature over the exchange hash. Let's change that signature.
        serverResponse.signature = try assertNoThrowWithValue(
            serverHostKey.sign(digest: SHA256.hash(data: [1, 2, 3, 4, 5]))
        )

        XCTAssertThrowsError(
            try client.receiveServerKeyExchangePayload(
                serverKeyExchangeMessage: serverResponse,
                initialExchangeBytes: &initialExchangeBytes,
                allocator: ByteBufferAllocator(),
                expectedKeySizes: AES128GCMOpenSSHTransportProtection.keySizes
            )
        ) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .invalidExchangeHashSignature)
        }
    }

    // MARK: - Agreement with OpenSSH on the classical path

    /// An SSH `mpint` (RFC 4251 section 5), written out here independently of
    /// the implementation's own encoder so that this test can disagree with it.
    private static func mpint(_ bytes: some Sequence<UInt8>) -> [UInt8] {
        var body = Array(bytes).drop(while: { $0 == 0 })
        if let first = body.first, first & 0x80 != 0 {
            body = ([0] + body)[...]
        }
        var out: [UInt8] = []
        var lengthBE = UInt32(body.count).bigEndian
        withUnsafeBytes(of: &lengthBE) { out.append(contentsOf: $0) }
        out.append(contentsOf: body)
        return out
    }

    /// Every other test here checks only that the two ends agree with each
    /// other, and both ends are this implementation. That cannot catch a
    /// change to how `K` is encoded, because a symmetric change still agrees:
    /// deliberately corrupting the shared secret as it enters the key
    /// derivation leaves all of them green. It is the same blind spot that let
    /// `mlkem768x25519-sha256` ship an `mpint` where OpenSSH writes a string.
    ///
    /// So here we act as the OpenSSH server for `curve25519-sha256`, build the
    /// exchange hash and the six session keys the way OpenSSH does, and check
    /// the client derives the same values. `K` is an `mpint` on this path.
    ///
    /// https://github.com/openssh/openssh-portable/blob/ebdaacf4907033af1cbf1fef593436081dcd67a7/kexc25519.c#L96-L109
    /// https://github.com/openssh/openssh-portable/blob/ebdaacf4907033af1cbf1fef593436081dcd67a7/kex.c#L1087-L1093
    func testClientMatchesOpenSSHForCurve25519() throws {
        var client = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>(
            ourRole: .client,
            previousSessionIdentifier: nil
        )
        let serverHostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let keySizes = AES128GCMOpenSSHTransportProtection.keySizes

        // Stand-in for V_C, V_S, I_C and I_S, which the state machine writes
        // before the key exchange runs. (Any bytes will work.)
        let transcriptStart = sshString("SSH-2.0-client".utf8) + sshString("SSH-2.0-server".utf8)

        let clientMessage = client.initiateKeyExchangeClientSide(allocator: ByteBufferAllocator())
        let clientPublicKeyBytes = Array(clientMessage.publicKey.readableBytesView)
        let clientPublicKey = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: clientPublicKeyBytes
        )

        // The mpint and string encodings of K differ only when K's first byte
        // has its high bit set, so keep drawing server keys until it does.
        var k: [UInt8] = []
        var serverPublicKeyBytes: [UInt8] = []
        for _ in 0..<64 {
            let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
            let sharedSecret = try serverPrivateKey.sharedSecretFromKeyAgreement(with: clientPublicKey)
            k = sharedSecret.withUnsafeBytes { Array($0) }
            serverPublicKeyBytes = Array(serverPrivateKey.publicKey.rawRepresentation)
            if k[0] & 0x80 != 0 {
                break
            }
        }
        guard k[0] & 0x80 != 0 else {
            XCTFail("K's high bit was clear in all 64 tries")
            return
        }

        var hostKeyBlob = ByteBufferAllocator().buffer(capacity: 128)
        hostKeyBlob.writeSSHHostKey(serverHostKey.publicKey)

        // H = HASH(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
        var exchangeHashInput = transcriptStart
        exchangeHashInput += sshString(hostKeyBlob.readableBytesView)
        exchangeHashInput += sshString(clientPublicKeyBytes)
        exchangeHashInput += sshString(serverPublicKeyBytes)
        exchangeHashInput += Self.mpint(k)
        let exchangeHash = SHA256.hash(data: exchangeHashInput)

        let replyMessage = SSHMessage.KeyExchangeECDHReplyMessage(
            hostKey: serverHostKey.publicKey,
            publicKey: ByteBuffer(bytes: serverPublicKeyBytes),
            signature: try serverHostKey.sign(digest: exchangeHash)
        )

        // If the client builds H differently, its signature check fails here.
        var initialExchangeBytes = ByteBuffer(bytes: transcriptStart)
        let clientKeys = try client.receiveServerKeyExchangePayload(
            serverKeyExchangeMessage: replyMessage,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: ByteBufferAllocator(),
            expectedKeySizes: keySizes
        )

        // RFC 4253 section 7.2: key = HASH(K || H || letter || session_id),
        // with K as an mpint. The session ID is H on a first key exchange.
        func expectedKey(_ letter: Unicode.Scalar, size: Int) -> [UInt8] {
            var hasher = SHA256()
            hasher.update(data: Self.mpint(k))
            hasher.update(data: Array(exchangeHash))
            hasher.update(data: [UInt8(ascii: letter)])
            hasher.update(data: Array(exchangeHash))
            return Array(hasher.finalize().prefix(size))
        }

        let keys = clientKeys.keys
        XCTAssertEqual(clientKeys.sessionID, ByteBuffer(bytes: exchangeHash))
        XCTAssertEqual(keys.initialOutboundIV, expectedKey("A", size: keySizes.ivSize))
        XCTAssertEqual(keys.initialInboundIV, expectedKey("B", size: keySizes.ivSize))
        XCTAssertEqual(
            keys.outboundEncryptionKey,
            SymmetricKey(data: expectedKey("C", size: keySizes.encryptionKeySize))
        )
        XCTAssertEqual(
            keys.inboundEncryptionKey,
            SymmetricKey(data: expectedKey("D", size: keySizes.encryptionKeySize))
        )
        XCTAssertEqual(keys.outboundMACKey, SymmetricKey(data: expectedKey("E", size: keySizes.macKeySize)))
        XCTAssertEqual(keys.inboundMACKey, SymmetricKey(data: expectedKey("F", size: keySizes.macKeySize)))
    }
}
