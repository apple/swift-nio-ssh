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
import Foundation
import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

/// The server side of a key exchange, up to and including the server's `newKeys`.
///
/// `NIOSSHHandler` cannot act as a server that has a host certificate, so these tests bring their own.
private struct KeyExchangeServer {
    /// The host key algorithms this server advertises.
    var advertisedAlgorithms: [Substring]

    /// The host key this server presents, whatever was negotiated.
    var presentedHostKey: NIOSSHPublicKey

    /// The key this server signs the exchange hash with.
    var signingKey: NIOSSHPrivateKey

    private static let version = "SSH-2.0-HostCertificateTests"

    /// Runs the key exchange against `client`.
    ///
    /// - returns: The host key algorithms the client offered, and whether it went on to accept the host key.
    func run(against client: EmbeddedChannel) throws -> (offered: [Substring], accepted: Bool) {
        let allocator = ByteBufferAllocator()
        var parser = SSHPacketParser(isServer: true, allocator: allocator)
        var serializer = SSHPacketSerializer()

        func receive() throws -> SSHMessage? {
            while let data = try client.readOutbound(as: IOData.self) {
                guard case .byteBuffer(var buffer) = data else {
                    preconditionFailure("Unexpected file region")
                }
                parser.append(bytes: &buffer)
            }
            return try parser.nextPacket()
        }

        func send(_ message: SSHMessage) throws {
            var buffer = allocator.buffer(capacity: 1024)
            try serializer.serialize(message: message, to: &buffer)
            try client.writeInbound(IOData.byteBuffer(buffer))
        }

        try client.connect(to: .init(unixDomainSocketPath: "/fake")).wait()

        guard case .some(.version(let clientVersion)) = try receive() else {
            throw UnexpectedMessage()
        }
        try send(.version(Self.version))

        guard case .some(.keyExchange(let clientKeyExchange)) = try receive() else {
            throw UnexpectedMessage()
        }
        // Agree with the client about everything but the host key and the key exchange algorithm.
        var serverKeyExchange = clientKeyExchange
        serverKeyExchange.keyExchangeAlgorithms = ["curve25519-sha256"]
        serverKeyExchange.serverHostKeyAlgorithms = self.advertisedAlgorithms
        try send(.keyExchange(serverKeyExchange))

        guard case .some(.keyExchangeInit(let ecdhInit)) = try receive() else {
            throw UnexpectedMessage()
        }

        let ephemeralKey = Curve25519.KeyAgreement.PrivateKey()
        let sharedSecret = try ephemeralKey.sharedSecretFromKeyAgreement(
            with: .init(rawRepresentation: ecdhInit.publicKey.readableBytesView)
        )
        let ephemeralPublicKey = ByteBuffer(bytes: ephemeralKey.publicKey.rawRepresentation)

        // The exchange hash, from RFC 5656 § 4.
        var exchange = allocator.buffer(capacity: 2048)
        exchange.writeSSHString(clientVersion.utf8)
        exchange.writeSSHString(Self.version.utf8)
        exchange.writeCompositeSSHString { $0.writeSSHMessage(.keyExchange(clientKeyExchange)) }
        exchange.writeCompositeSSHString { $0.writeSSHMessage(.keyExchange(serverKeyExchange)) }
        exchange.writeCompositeSSHString { $0.writeSSHHostKey(self.presentedHostKey) }
        exchange.writeSSHString(ecdhInit.publicKey.readableBytesView)
        exchange.writeSSHString(ephemeralPublicKey.readableBytesView)
        sharedSecret.withUnsafeBytes { _ = exchange.writePositiveMPInt($0) }
        let exchangeHash = SHA256.hash(data: exchange.readableBytesView)

        try send(
            .keyExchangeReply(
                .init(
                    hostKey: self.presentedHostKey,
                    publicKey: ephemeralPublicKey,
                    signature: self.signingKey.sign(digest: exchangeHash)
                )
            )
        )
        try send(.newKeys)
        client.embeddedEventLoop.run()

        // The client only sends newKeys once its delegate has accepted the host key.
        guard case .some(.newKeys) = try receive() else {
            return (clientKeyExchange.serverHostKeyAlgorithms, false)
        }
        return (clientKeyExchange.serverHostKeyAlgorithms, true)
    }

    struct UnexpectedMessage: Error {}
}

/// Accepts only host certificates from `authority`, and records every host key it is asked about.
private final class CertificateAuthorityDelegate: NIOSSHClientServerAuthenticationDelegate {
    struct NotACertificate: Error {}

    private let authority: NIOSSHPublicKey
    private let hostname: String
    private(set) var hostKeys: [NIOSSHPublicKey] = []

    init(authority: NIOSSHPublicKey, hostname: String) {
        self.authority = authority
        self.hostname = hostname
    }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        self.hostKeys.append(hostKey)
        validationCompletePromise.completeWith(
            Result {
                guard let certificate = NIOSSHCertifiedPublicKey(hostKey) else {
                    throw NotACertificate()
                }
                _ = try certificate.validate(
                    principal: self.hostname,
                    type: .host,
                    allowedAuthoritySigningKeys: [self.authority]
                )
            }
        )
    }
}

final class HostCertificateTests: XCTestCase {
    private static let hostname = "host.example.com"

    private let authority = Curve25519.Signing.PrivateKey()

    private var authorityPublicKey: NIOSSHPublicKey {
        NIOSSHPrivateKey(ed25519Key: self.authority).publicKey
    }

    private func certify(_ key: NIOSSHPublicKey, for hostname: String = hostname) throws -> NIOSSHPublicKey {
        let now = UInt64(Date().timeIntervalSince1970)
        var certificate = try NIOSSHCertifiedPublicKey(
            nonce: ByteBuffer(repeating: 0x2a, count: 32),
            serial: 1,
            type: .host,
            key: key,
            keyID: "test host",
            validPrincipals: [hostname],
            validAfter: now - 60,
            validBefore: now + 3600,
            criticalOptions: [:],
            extensions: [:],
            signatureKey: self.authorityPublicKey,
            signature: .init(backingSignature: .ed25519(.data(Data())))
        )
        certificate.signature = .init(
            backingSignature: .ed25519(
                .data(try self.authority.signature(for: certificate.signableBytes.readableBytesView))
            )
        )
        return NIOSSHPublicKey(certificate)
    }

    /// Makes a client that uses the default host key algorithms, unless given others.
    private func makeClient(
        hostKeyAlgorithms: [NIOSSHHostKeyAlgorithm]? = nil,
        delegate: NIOSSHClientServerAuthenticationDelegate
    ) throws -> EmbeddedChannel {
        var configuration = SSHClientConfiguration(
            userAuthDelegate: InfinitePasswordDelegate(),
            serverAuthDelegate: delegate
        )
        if let hostKeyAlgorithms {
            configuration.hostKeyAlgorithms = hostKeyAlgorithms
        }

        let channel = EmbeddedChannel()
        try channel.pipeline.syncOperations.addHandler(
            NIOSSHHandler(
                role: .client(configuration),
                allocator: channel.allocator,
                inboundChildChannelInitializer: nil
            )
        )
        return channel
    }

    private func makeAuthorityDelegate() -> CertificateAuthorityDelegate {
        CertificateAuthorityDelegate(authority: self.authorityPublicKey, hostname: Self.hostname)
    }

    func testCertificatesAreNotOfferedByDefault() throws {
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let client = try self.makeClient(delegate: AcceptAllHostKeysDelegate())
        defer { _ = try? client.finish(acceptAlreadyClosed: true) }

        let server = KeyExchangeServer(
            advertisedAlgorithms: ["ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"],
            presentedHostKey: hostKey.publicKey,
            signingKey: hostKey
        )
        let result = try server.run(against: client)
        XCTAssertEqual(
            result.offered,
            ["ssh-ed25519", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp521"]
        )
        XCTAssertTrue(result.accepted)
    }

    func testClientCanAcceptEveryKindOfCertificate() throws {
        let hostKeys: [(NIOSSHHostKeyAlgorithm, NIOSSHPrivateKey)] = [
            (.certifiedEd25519, NIOSSHPrivateKey(ed25519Key: .init())),
            (.certifiedECDSAP256, NIOSSHPrivateKey(p256Key: .init())),
            (.certifiedECDSAP384, NIOSSHPrivateKey(p384Key: .init())),
            (.certifiedECDSAP521, NIOSSHPrivateKey(p521Key: .init())),
        ]

        for (algorithm, hostKey) in hostKeys {
            let certificate = try self.certify(hostKey.publicKey)
            let delegate = self.makeAuthorityDelegate()
            let client = try self.makeClient(hostKeyAlgorithms: [algorithm], delegate: delegate)
            defer { _ = try? client.finish(acceptAlreadyClosed: true) }

            let server = KeyExchangeServer(
                advertisedAlgorithms: [Substring(String(certificate.keyPrefix))],
                presentedHostKey: certificate,
                signingKey: hostKey
            )
            XCTAssertTrue(try server.run(against: client).accepted)
            XCTAssertEqual(delegate.hostKeys, [certificate])
        }
    }

    func testClientCanPreferCertificates() throws {
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let certificate = try self.certify(hostKey.publicKey)
        let delegate = self.makeAuthorityDelegate()
        let client = try self.makeClient(hostKeyAlgorithms: [.certifiedEd25519, .ed25519], delegate: delegate)
        defer { _ = try? client.finish(acceptAlreadyClosed: true) }

        let server = KeyExchangeServer(
            advertisedAlgorithms: ["ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"],
            presentedHostKey: certificate,
            signingKey: hostKey
        )
        let result = try server.run(against: client)
        XCTAssertEqual(result.offered, ["ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"])
        XCTAssertTrue(result.accepted)
        XCTAssertEqual(delegate.hostKeys, [certificate])
    }

    func testClientCanRequireCertificates() throws {
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let client = try self.makeClient(
            hostKeyAlgorithms: [.certifiedEd25519],
            delegate: AcceptAllHostKeysDelegate()
        )
        defer { _ = try? client.finish(acceptAlreadyClosed: true) }

        let server = KeyExchangeServer(
            advertisedAlgorithms: ["ssh-ed25519"],
            presentedHostKey: hostKey.publicKey,
            signingKey: hostKey
        )
        XCTAssertThrowsError(try server.run(against: client)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .keyExchangeNegotiationFailure)
        }
    }

    func testCertificateForAnotherHostCanBeRejected() throws {
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let client = try self.makeClient(
            hostKeyAlgorithms: [.certifiedEd25519],
            delegate: self.makeAuthorityDelegate()
        )
        defer { _ = try? client.finish(acceptAlreadyClosed: true) }

        let server = KeyExchangeServer(
            advertisedAlgorithms: ["ssh-ed25519-cert-v01@openssh.com"],
            presentedHostKey: try self.certify(hostKey.publicKey, for: "other.example.com"),
            signingKey: hostKey
        )
        XCTAssertThrowsError(try server.run(against: client)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidCertificate)
        }
    }

    func testPlainHostKeyIsRejectedAfterNegotiatingACertificate() throws {
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let client = try self.makeClient(
            hostKeyAlgorithms: [.certifiedEd25519],
            delegate: AcceptAllHostKeysDelegate()
        )
        defer { _ = try? client.finish(acceptAlreadyClosed: true) }

        let server = KeyExchangeServer(
            advertisedAlgorithms: ["ssh-ed25519-cert-v01@openssh.com"],
            presentedHostKey: hostKey.publicKey,
            signingKey: hostKey
        )
        XCTAssertThrowsError(try server.run(against: client)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidHostKeyForKeyExchange)
        }
    }

    func testCertificateIsRejectedUnlessTheClientOfferedCertificates() throws {
        // Delegates that weren't written for certificates must never be asked about one.
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let delegate = self.makeAuthorityDelegate()
        let client = try self.makeClient(delegate: delegate)
        defer { _ = try? client.finish(acceptAlreadyClosed: true) }

        let server = KeyExchangeServer(
            advertisedAlgorithms: ["ssh-ed25519"],
            presentedHostKey: try self.certify(hostKey.publicKey),
            signingKey: hostKey
        )
        XCTAssertThrowsError(try server.run(against: client)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidHostKeyForKeyExchange)
        }
        XCTAssertEqual(delegate.hostKeys, [])
    }

    func testCertificateWithoutItsPrivateKeyIsRejected() throws {
        // Certificates are public, so anyone can present one. Only the host can sign the exchange hash with its key.
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let client = try self.makeClient(
            hostKeyAlgorithms: [.certifiedEd25519],
            delegate: AcceptAllHostKeysDelegate()
        )
        defer { _ = try? client.finish(acceptAlreadyClosed: true) }

        let server = KeyExchangeServer(
            advertisedAlgorithms: ["ssh-ed25519-cert-v01@openssh.com"],
            presentedHostKey: try self.certify(hostKey.publicKey),
            signingKey: NIOSSHPrivateKey(ed25519Key: .init())
        )
        XCTAssertThrowsError(try server.run(against: client)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidExchangeHashSignature)
        }
    }
}
