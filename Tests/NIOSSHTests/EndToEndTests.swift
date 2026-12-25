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
import NIOEmbedded
import XCTest

@testable import NIOSSH

enum EndToEndTestError: Error {
    case unableToCreateChildChannel
}

class BackToBackEmbeddedChannel {
    private(set) var client: EmbeddedChannel
    private(set) var server: EmbeddedChannel
    private var loop: EmbeddedEventLoop

    private(set) var activeServerChannels: [Channel]

    var clientSSHHandler: NIOSSHHandler? {
        try? self.client.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
    }

    var serverSSHHandler: NIOSSHHandler? {
        try? self.server.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
    }

    init() {
        self.loop = EmbeddedEventLoop()
        self.client = EmbeddedChannel(loop: self.loop)
        self.server = EmbeddedChannel(loop: self.loop)
        self.activeServerChannels = []
    }

    func run() {
        self.loop.run()
    }

    func interactInMemory() throws {
        var workToDo = true

        while workToDo {
            workToDo = false

            self.loop.run()
            let clientDatum = try self.client.readOutbound(as: IOData.self)
            let serverDatum = try self.server.readOutbound(as: IOData.self)

            if let clientMsg = clientDatum {
                try self.server.writeInbound(clientMsg)
                workToDo = true
            }

            if let serverMsg = serverDatum {
                try self.client.writeInbound(serverMsg)
                workToDo = true
            }
        }
    }

    func advanceTime(by increment: TimeAmount) {
        self.loop.advanceTime(by: increment)
    }

    func activate() throws {
        // A weird wrinkle of embedded channel is that it only properly activates on connect.
        try self.client.connect(to: .init(unixDomainSocketPath: "/fake")).wait()
        try self.server.connect(to: .init(unixDomainSocketPath: "/fake")).wait()
    }

    func configureWithHarness(_ harness: TestHarness) throws {
        var clientConfiguration = SSHClientConfiguration(
            userAuthDelegate: harness.clientAuthDelegate,
            serverAuthDelegate: harness.clientServerAuthDelegate,
            globalRequestDelegate: harness.clientGlobalRequestDelegate,
            transportProtectionSchemes: harness.clientTransportProtectionSchemes
        )
        if let maximumPacketSize = harness.clientMaximumPacketSize {
            clientConfiguration.maximumPacketSize = maximumPacketSize
        }

        var serverConfiguration = SSHServerConfiguration(
            hostKeys: harness.serverHostKeys,
            userAuthDelegate: harness.serverAuthDelegate,
            globalRequestDelegate: harness.serverGlobalRequestDelegate,
            banner: harness.serverAuthBanner,
            transportProtectionSchemes: harness.serverTransportProtectionSchemes
        )
        if let maximumPacketSize = harness.serverMaximumPacketSize {
            serverConfiguration.maximumPacketSize = maximumPacketSize
        }

        let clientHandler = NIOSSHHandler(
            role: .client(clientConfiguration),
            allocator: self.client.allocator,
            inboundChildChannelInitializer: nil
        )
        let serverHandler = NIOSSHHandler(
            role: .server(serverConfiguration),
            allocator: self.server.allocator
        ) { channel, _ in
            self.activeServerChannels.append(channel)
            let boxedSelf = NIOLoopBound(self, eventLoop: channel.eventLoop)
            channel.closeFuture.whenComplete { _ in
                boxedSelf.value.activeServerChannels.removeAll(where: { $0 === channel })
            }
            return channel.eventLoop.makeSucceededFuture(())
        }

        try self.client.pipeline.syncOperations.addHandler(clientHandler)
        try self.server.pipeline.syncOperations.addHandler(serverHandler)
    }

    func finish() throws {
        XCTAssertNoThrow(XCTAssertTrue(try self.client.finish(acceptAlreadyClosed: true).isClean))
        XCTAssertNoThrow(XCTAssertTrue(try self.server.finish(acceptAlreadyClosed: true).isClean))
        XCTAssertNoThrow(try self.loop.syncShutdownGracefully())
    }

    func createNewChannel() throws -> Channel {
        var clientChannel = Optional<Channel>.none
        self.clientSSHHandler?.createChannel { channel, _ in
            clientChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = clientChannel else {
            XCTFail("Unable to create child channel")
            throw EndToEndTestError.unableToCreateChildChannel
        }

        return channel
    }
}

/// A straightforward test harness.
struct TestHarness {
    var clientAuthDelegate: NIOSSHClientUserAuthenticationDelegate = InfinitePasswordDelegate()

    var clientServerAuthDelegate: NIOSSHClientServerAuthenticationDelegate = AcceptAllHostKeysDelegate()

    var clientGlobalRequestDelegate: GlobalRequestDelegate?

    var serverAuthDelegate: NIOSSHServerUserAuthenticationDelegate = DenyThenAcceptDelegate(messagesToDeny: 0)

    var serverGlobalRequestDelegate: GlobalRequestDelegate?

    var serverHostKeys: [NIOSSHPrivateKey] = [.init(ed25519Key: .init())]

    var serverAuthBanner: SSHServerConfiguration.UserAuthBanner?

    var clientTransportProtectionSchemes: [NIOSSHTransportProtection.Type] =
        Constants.bundledTransportProtectionSchemes

    var serverTransportProtectionSchemes: [NIOSSHTransportProtection.Type] =
        Constants.bundledTransportProtectionSchemes

    var clientMaximumPacketSize: Int?

    var serverMaximumPacketSize: Int?
}

final class UserEventExpecter: ChannelInboundHandler {
    typealias InboundIn = Any

    var userEvents: [Any] = []

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        self.userEvents.append(event)
        context.fireUserInboundEventTriggered(event)
    }
}

final class PrivateKeyClientAuth: NIOSSHClientUserAuthenticationDelegate {
    private var key: NIOSSHPrivateKey?

    init(_ key: NIOSSHPrivateKey) {
        self.key = key
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        guard availableMethods.contains(.publicKey), let key = self.key else {
            nextChallengePromise.succeed(nil)
            return
        }

        self.key = nil
        nextChallengePromise.succeed(
            .init(username: "foo", serviceName: "ssh-connection", offer: .privateKey(.init(privateKey: key)))
        )
    }
}

final class ExpectPublicKeyAuth: NIOSSHServerUserAuthenticationDelegate {
    private var key: NIOSSHPublicKey

    init(_ key: NIOSSHPublicKey) {
        self.key = key
    }

    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .publicKey

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        guard case .publicKey(let actualKey) = request.request else {
            responsePromise.succeed(.failure)
            return
        }

        if actualKey.publicKey == self.key {
            responsePromise.succeed(.success)
        } else {
            responsePromise.succeed(.failure)
        }
    }
}

class EndToEndTests: XCTestCase {
    var channel: BackToBackEmbeddedChannel!

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
    }

    /// This test validates that all the channel requests round-trip appropriately.
    func testChannelRequests() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Create a channel.
        let clientChannel = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())
        guard let serverChannel = self.channel.activeServerChannels.first else {
            XCTFail("Server channel not created")
            return
        }

        let userEventRecorder = UserEventExpecter()
        XCTAssertNoThrow(try serverChannel.pipeline.syncOperations.addHandler(userEventRecorder))

        func helper<Event: Equatable>(_ event: Event) {
            let clientSent = NIOLoopBoundBox(false, eventLoop: clientChannel.eventLoop)

            let promise = clientChannel.eventLoop.makePromise(of: Void.self)
            clientChannel.pipeline.syncOperations.triggerUserOutboundEvent(event, promise: promise)
            promise.futureResult.whenSuccess { clientSent.value = true }
            XCTAssertNoThrow(try self.channel.interactInMemory())

            XCTAssertTrue(clientSent.value)
            XCTAssertEqual(userEventRecorder.userEvents.last as? Event?, event)
        }

        helper(SSHChannelRequestEvent.ExecRequest(command: "uname -a", wantReply: true))
        helper(SSHChannelRequestEvent.EnvironmentRequest(wantReply: true, name: "foo", value: "bar"))
        helper(SSHChannelRequestEvent.ExitStatus(exitStatus: 5))
        helper(
            SSHChannelRequestEvent.PseudoTerminalRequest(
                wantReply: true,
                term: "vt100",
                terminalCharacterWidth: 80,
                terminalRowHeight: 24,
                terminalPixelWidth: 0,
                terminalPixelHeight: 0,
                terminalModes: .init([.ECHO: 5])
            )
        )
        helper(SSHChannelRequestEvent.ShellRequest(wantReply: true))
        helper(
            SSHChannelRequestEvent.ExitSignal(
                signalName: "ILL",
                errorMessage: "illegal instruction",
                language: "en",
                dumpedCore: true
            )
        )
        helper(SSHChannelRequestEvent.SubsystemRequest(subsystem: "file transfer", wantReply: false))
        helper(
            SSHChannelRequestEvent.WindowChangeRequest(
                terminalCharacterWidth: 0,
                terminalRowHeight: 0,
                terminalPixelWidth: 720,
                terminalPixelHeight: 480
            )
        )
        helper(SSHChannelRequestEvent.LocalFlowControlRequest(clientCanDo: true))
        helper(SSHChannelRequestEvent.SignalRequest(signal: "USR1"))
        helper(ChannelSuccessEvent())
        helper(ChannelFailureEvent())
    }

    func testLargestMaximumPacketSizeConfiguration() throws {
        var harness = TestHarness()
        harness.clientMaximumPacketSize = 2_147_482_555
        harness.serverMaximumPacketSize = 2_147_482_555
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let clientChannel = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())
        guard let serverChannel = self.channel.activeServerChannels.first else {
            XCTFail("Server channel not created")
            return
        }

        XCTAssertEqual(
            try clientChannel.getOption(SSHChildChannelOptions.peerMaximumMessageLength).wait(),
            2_147_482_555
        )
        XCTAssertEqual(
            try serverChannel.getOption(SSHChildChannelOptions.peerMaximumMessageLength).wait(),
            2_147_482_555
        )

        let clientReads = ReadRecordingHandler()
        let serverReads = ReadRecordingHandler()
        XCTAssertNoThrow(try clientChannel.pipeline.syncOperations.addHandler(clientReads))
        XCTAssertNoThrow(try serverChannel.pipeline.syncOperations.addHandler(serverReads))

        let clientPayload = ByteBuffer(repeating: 0x2A, count: 64 * 1024)
        let serverPayload = ByteBuffer(repeating: 0x17, count: 64 * 1024)
        clientChannel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(clientPayload)), promise: nil)
        serverChannel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(serverPayload)), promise: nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(serverReads.reads, [SSHChannelData(type: .channel, data: .byteBuffer(clientPayload))])
        XCTAssertEqual(clientReads.reads, [SSHChannelData(type: .channel, data: .byteBuffer(serverPayload))])
    }

    // Regression test for GHSA-hvjh-mq85-8j4w. AES-GCM sends the packet length in the clear and it is read before
    // the tag is checked, so a peer can claim any length. At the largest configurable maximum packet size, lengths
    // near UInt32.max must be rejected rather than overflow when the MAC length is added.
    func testForgedPacketLengthsAtLargestMaximumPacketSize() throws {
        // Raising the ceiling would make the overflow reachable again.
        XCTAssertEqual(Constants.maximumChannelPacketSize, 2_147_482_555)

        // 2_147_483_579 is the maximum packet size plus 1024 bytes of framing headroom. Adding the largest supported
        // MAC (64 bytes) and the 4-byte length field gives exactly Int32.max, so this holds on 32-bit platforms too.
        let cases: [(length: UInt32, accepted: Bool)] = [(2_147_483_579, true), (2_147_483_580, false), (.max, false)]
        for (length, accepted) in cases {
            let channel = BackToBackEmbeddedChannel()
            var harness = TestHarness()
            harness.serverMaximumPacketSize = Int(Constants.maximumChannelPacketSize)
            XCTAssertNoThrow(try channel.configureWithHarness(harness))
            XCTAssertNoThrow(try channel.activate())
            XCTAssertNoThrow(try channel.interactInMemory())

            var firstBlock = ByteBuffer()
            firstBlock.writeInteger(length)
            firstBlock.writeRepeatingByte(0, count: 12)
            if accepted {
                XCTAssertNoThrow(try channel.server.writeInbound(firstBlock), "length \(length)")
            } else {
                XCTAssertThrowsError(try channel.server.writeInbound(firstBlock), "length \(length)") { error in
                    XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation, "length \(length)")
                }
            }
            XCTAssertNoThrow(try channel.finish(), "length \(length)")
        }
    }

    // The schemes used here share TestTransportProtection's wire name, so one side can use them while the other
    // uses a well-behaved scheme.
    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    private func assertKeyExchangeFails(
        clientSchemes: [NIOSSHTransportProtection.Type],
        serverSchemes: [NIOSSHTransportProtection.Type],
        onServer failsOnServer: Bool,
        reportingMACLength macLength: Int,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let channel = BackToBackEmbeddedChannel()
        var harness = TestHarness()
        harness.clientTransportProtectionSchemes = clientSchemes
        harness.serverTransportProtectionSchemes = serverSchemes
        let clientErrors = ErrorLoggingHandler()
        let serverErrors = ErrorLoggingHandler()
        try channel.configureWithHarness(harness)
        try channel.client.pipeline.syncOperations.addHandler(clientErrors)
        try channel.server.pipeline.syncOperations.addHandler(serverErrors)
        try channel.activate()

        XCTAssertThrowsError(try channel.interactInMemory(), file: file, line: line)

        let (failingSide, otherSide) = failsOnServer ? (serverErrors, clientErrors) : (clientErrors, serverErrors)
        XCTAssertEqual(otherSide.errors.count, 0, file: file, line: line)
        XCTAssertEqual(failingSide.errors.count, 1, file: file, line: line)
        XCTAssertEqual(
            (failingSide.errors.first as? NIOSSHError)?.type,
            .keyExchangeNegotiationFailure,
            file: file,
            line: line
        )
        let description = failingSide.errors.first.map { String(describing: $0) } ?? ""
        let expectedDiagnostic =
            "transport protection \(TestTransportProtection.cipherName) reports a MAC length of \(macLength) "
            + "bytes, outside the supported range 0...64"
        XCTAssertTrue(description.contains(expectedDiagnostic), description, file: file, line: line)

        // The failing side stopped mid-handshake, so the other side may have bytes it never got to deliver.
        // Discard them; finish() then checks that nothing else is left and shuts the event loop down.
        while try channel.client.readOutbound(as: IOData.self) != nil {}
        while try channel.server.readOutbound(as: IOData.self) != nil {}
        XCTAssertNoThrow(try channel.finish(), file: file, line: line)
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    func testTransportProtectionWithOversizedMACFailsConnection() throws {
        try self.assertKeyExchangeFails(
            clientSchemes: [OversizedMACTestTransportProtection.self],
            serverSchemes: [TestTransportProtection.self],
            onServer: false,
            reportingMACLength: 65
        )
        try self.assertKeyExchangeFails(
            clientSchemes: [TestTransportProtection.self],
            serverSchemes: [OversizedMACTestTransportProtection.self],
            onServer: true,
            reportingMACLength: 65
        )
    }

    // The key exchange validates the MAC length when it creates the scheme, and the packet parser checks it again
    // when NEWKEYS arrives, so a scheme whose `macBytes` changes in between fails the connection there.
    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    func testTransportProtectionWhoseMACLengthChangesBeforeNewKeysFailsConnection() throws {
        try self.assertKeyExchangeFails(
            clientSchemes: [TestTransportProtection.self],
            serverSchemes: [MACLengthChangesBeforeNewKeysTestTransportProtection.self],
            onServer: true,
            reportingMACLength: -1
        )
    }

    // Once encryption is installed the packet parser uses the MAC length it validated, so later changes to
    // `macBytes` have no effect.
    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    func testTransportProtectionWhoseMACLengthChangesAfterNewKeysKeepsWorking() throws {
        try self.assertHandshakeAndDataTransfer(
            clientSchemes: [TestTransportProtection.self],
            serverSchemes: [MACLengthChangesAfterNewKeysTestTransportProtection.self]
        )
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    private final class UnselectableSelectedCipherFirstMACTestTransportProtection:
        SelectedCipherFirstMACTestTransportProtection
    {
        override var macBytes: Int {
            XCTFail("Negotiated a MAC that the peer did not offer")
            return super.macBytes
        }
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    private final class UnselectableSelectedCipherSupportedMACTestTransportProtection:
        SelectedCipherSupportedMACTestTransportProtection
    {
        override var macBytes: Int {
            XCTFail("Negotiated a lower-priority MAC instead of the client's first mutual preference")
            return super.macBytes
        }
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    private final class ClientOnlyCipherFirstMACTestTransportProtection: TestTransportProtection {
        override class var cipherName: String { "client-only-cipher" }
        override class var macName: String? { "first-mac" }
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    private final class ServerOnlyCipherFirstMACTestTransportProtection: TestTransportProtection {
        override class var cipherName: String { "server-only-cipher" }
        override class var macName: String? { "first-mac" }
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    private func assertHandshakeAndDataTransfer(
        clientSchemes: [NIOSSHTransportProtection.Type],
        serverSchemes: [NIOSSHTransportProtection.Type],
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let channel = BackToBackEmbeddedChannel()
        defer {
            XCTAssertNoThrow(try channel.finish(), file: file, line: line)
        }

        var harness = TestHarness()
        harness.clientTransportProtectionSchemes = clientSchemes
        harness.serverTransportProtectionSchemes = serverSchemes
        XCTAssertNoThrow(try channel.configureWithHarness(harness), file: file, line: line)
        XCTAssertNoThrow(try channel.activate(), file: file, line: line)
        XCTAssertNoThrow(try channel.interactInMemory(), file: file, line: line)

        let clientChannel = try channel.createNewChannel()
        XCTAssertNoThrow(try channel.interactInMemory(), file: file, line: line)
        let serverChannel = try XCTUnwrap(channel.activeServerChannels.first, file: file, line: line)

        let serverReads = ReadRecordingHandler()
        XCTAssertNoThrow(try serverChannel.pipeline.syncOperations.addHandler(serverReads), file: file, line: line)
        let payload = ByteBuffer(repeating: 0x42, count: 1024)
        clientChannel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(payload)), promise: nil)
        XCTAssertNoThrow(try channel.interactInMemory(), file: file, line: line)

        XCTAssertEqual(
            serverReads.reads,
            [SSHChannelData(type: .channel, data: .byteBuffer(payload))],
            file: file,
            line: line
        )
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    private func assertNegotiationFails(
        clientSchemes: [NIOSSHTransportProtection.Type],
        serverSchemes: [NIOSSHTransportProtection.Type],
        onServer failsOnServer: Bool,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let channel = BackToBackEmbeddedChannel()
        defer {
            while (try? channel.client.readOutbound(as: IOData.self)) != nil {}
            while (try? channel.server.readOutbound(as: IOData.self)) != nil {}
            XCTAssertNoThrow(try channel.finish(), file: file, line: line)
        }

        var harness = TestHarness()
        harness.clientTransportProtectionSchemes = clientSchemes
        harness.serverTransportProtectionSchemes = serverSchemes
        let clientErrors = ErrorLoggingHandler()
        let serverErrors = ErrorLoggingHandler()
        try channel.configureWithHarness(harness)
        try channel.client.pipeline.syncOperations.addHandler(clientErrors)
        try channel.server.pipeline.syncOperations.addHandler(serverErrors)
        try channel.activate()

        XCTAssertThrowsError(try channel.interactInMemory(), file: file, line: line) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .keyExchangeNegotiationFailure, file: file, line: line)
        }

        let (failingSide, otherSide) = failsOnServer ? (serverErrors, clientErrors) : (clientErrors, serverErrors)
        XCTAssertEqual(otherSide.errors.count, 0, file: file, line: line)
        XCTAssertEqual(failingSide.errors.count, 1, file: file, line: line)
        XCTAssertEqual(
            (failingSide.errors.first as? NIOSSHError)?.type,
            .keyExchangeNegotiationFailure,
            file: file,
            line: line
        )
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    func testAEADNegotiatesWhenPeerOffersOnlyUnusedMACs() throws {
        let aeadOnly: [NIOSSHTransportProtection.Type] = [AES128GCMOpenSSHTransportProtection.self]
        let aeadWithETM: [NIOSSHTransportProtection.Type] = [
            AES128GCMOpenSSHTransportProtection.self,
            UnusedETMTestTransportProtection.self,
        ]

        try self.assertHandshakeAndDataTransfer(clientSchemes: aeadOnly, serverSchemes: aeadWithETM)
        try self.assertHandshakeAndDataTransfer(clientSchemes: aeadWithETM, serverSchemes: aeadOnly)
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    func testNonAEADNegotiationFallsBackPastUnsupportedFirstClientMAC() throws {
        try self.assertHandshakeAndDataTransfer(
            clientSchemes: [
                UnselectableSelectedCipherFirstMACTestTransportProtection.self,
                SelectedCipherSupportedMACTestTransportProtection.self,
            ],
            serverSchemes: [SelectedCipherSupportedMACTestTransportProtection.self]
        )
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    func testNonAEADNegotiationPrefersClientFirstMutualMAC() throws {
        try self.assertHandshakeAndDataTransfer(
            clientSchemes: [
                SelectedCipherFirstMACTestTransportProtection.self,
                UnselectableSelectedCipherSupportedMACTestTransportProtection.self,
            ],
            serverSchemes: [
                UnselectableSelectedCipherSupportedMACTestTransportProtection.self,
                SelectedCipherFirstMACTestTransportProtection.self,
            ]
        )
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    func testNonAEADDisjointMACsFailWithoutSkippingToAEAD() throws {
        try self.assertNegotiationFails(
            clientSchemes: [
                SelectedCipherFirstMACTestTransportProtection.self,
                AES128GCMOpenSSHTransportProtection.self,
            ],
            serverSchemes: [
                SelectedCipherSupportedMACTestTransportProtection.self,
                AES128GCMOpenSSHTransportProtection.self,
            ],
            onServer: true
        )
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    func testMACNegotiationFailsWhenFirstMutualMACHasNoSchemeForSelectedCipher() throws {
        // Client lacks (selected-cipher, first-mac) while server has it; client must reject.
        try self.assertNegotiationFails(
            clientSchemes: [
                ClientOnlyCipherFirstMACTestTransportProtection.self,
                SelectedCipherSupportedMACTestTransportProtection.self,
            ],
            serverSchemes: [
                SelectedCipherSupportedMACTestTransportProtection.self,
                SelectedCipherFirstMACTestTransportProtection.self,
            ],
            onServer: false
        )

        // Server lacks (selected-cipher, first-mac) while client has it; server must reject.
        try self.assertNegotiationFails(
            clientSchemes: [
                SelectedCipherFirstMACTestTransportProtection.self,
                SelectedCipherSupportedMACTestTransportProtection.self,
            ],
            serverSchemes: [
                SelectedCipherSupportedMACTestTransportProtection.self,
                ServerOnlyCipherFirstMACTestTransportProtection.self,
            ],
            onServer: true
        )
    }

    func testGlobalRequestWithDefaultDelegate() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        func helper(_ request: GlobalRequest.TCPForwardingRequest) throws -> GlobalRequest.TCPForwardingResponse? {
            let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
            self.channel.clientSSHHandler?.sendTCPForwardingRequest(request, promise: promise)
            try self.channel.interactInMemory()
            return try promise.futureResult.wait()
        }

        // The default delegate rejects everything.
        XCTAssertThrowsError(try helper(.listen(host: "localhost", port: 8765))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .globalRequestRefused)
        }
        XCTAssertThrowsError(try helper(.cancel(host: "localhost", port: 8765))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .globalRequestRefused)
        }
    }

    func testGlobalRequestWithCustomDelegate() throws {
        class CustomGlobalRequestDelegate: GlobalRequestDelegate {
            var requests: [GlobalRequest.TCPForwardingRequest] = []

            var port: Int? = 0

            func tcpForwardingRequest(
                _ request: GlobalRequest.TCPForwardingRequest,
                handler: NIOSSHHandler,
                promise: EventLoopPromise<GlobalRequest.TCPForwardingResponse>
            ) {
                self.requests.append(request)
                let port = self.port
                self.port = nil
                promise.succeed(.init(boundPort: port))
            }
        }

        let customDelegate = CustomGlobalRequestDelegate()
        var harness = TestHarness()
        harness.serverGlobalRequestDelegate = customDelegate

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        func helper(_ request: GlobalRequest.TCPForwardingRequest) throws -> GlobalRequest.TCPForwardingResponse? {
            let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
            self.channel.clientSSHHandler?.sendTCPForwardingRequest(request, promise: promise)
            try self.channel.interactInMemory()
            return try promise.futureResult.wait()
        }

        // This delegate accepts things.
        let firstResponse = try helper(.listen(host: "localhost", port: 8765))
        let secondResponse = try helper(.cancel(host: "localhost", port: 8765))

        XCTAssertEqual(firstResponse, GlobalRequest.TCPForwardingResponse(boundPort: 0))
        XCTAssertEqual(secondResponse, GlobalRequest.TCPForwardingResponse(boundPort: nil))

        XCTAssertEqual(
            customDelegate.requests,
            [.listen(host: "localhost", port: 8765), .cancel(host: "localhost", port: 8765)]
        )
    }

    func testUnknownGlobalRequestCanTriggerResponse() throws {
        // This test verifies that, when the boolean `wantReply` is true, an error reply is sent back

        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Force unwrap is used, because this is a test and the handler must exist
        let clientSSHHandler = self.channel.clientSSHHandler!

        // The arbitrary number of 12 has no meaning here
        // What _is_ important is that the amount of added bytes is greater than 0
        var randomPayload = self.channel.client.allocator.buffer(capacity: 12)
        randomPayload.writeBytes(Array(randomBytes: 12))

        let firstReply = self.channel.client.eventLoop.makePromise(of: ByteBuffer?.self)
        clientSSHHandler.sendGlobalRequestMessage(
            .init(wantReply: true, type: .unknown("test", randomPayload)),
            promise: firstReply
        )

        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertThrowsError(try firstReply.futureResult.wait())

        let secondReply = self.channel.client.eventLoop.makePromise(of: ByteBuffer?.self)
        clientSSHHandler.sendGlobalRequestMessage(
            .init(wantReply: false, type: .unknown("test", randomPayload)),
            promise: secondReply
        )

        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertNil(try secondReply.futureResult.wait())
    }

    func testGlobalRequestTooEarlyIsDelayed() throws {
        let completed = NIOLoopBoundBox(false, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        promise.futureResult.whenComplete { _ in completed.value = true }

        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))

        // Issue a forwarding request early. This should be queued.
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(
            .listen(host: "localhost", port: 2222),
            promise: promise
        )
        XCTAssertFalse(completed.value)

        // Activate. This will complete the forwarding request.
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertTrue(completed.value)
    }

    func testGlobalRequestsAreCancelledIfRemoved() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Enqueue a global request.
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        promise.futureResult.whenFailure { error in err.value = error }
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(
            .listen(host: "localhost", port: 1234),
            promise: promise
        )
        XCTAssertNil(err.value)

        self.channel.client.close(promise: nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(err.value as? ChannelError, .eof)
    }

    func testNeverStartedGlobalRequestsAreCancelledIfRemoved() throws {
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        promise.futureResult.whenFailure { error in err.value = error }

        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))

        // Enqueue a forwarding request
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(
            .listen(host: "localhost", port: 1234),
            promise: promise
        )
        XCTAssertNil(err.value)

        // Now close the channel.
        self.channel.client.close(promise: nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(err.value as? ChannelError, .eof)
    }

    func testGlobalRequestAfterCloseFails() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Get an early ref to the handler.
        let handler = self.channel.clientSSHHandler

        // Close.
        self.channel.client.close(promise: nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Enqueue a global request.
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        promise.futureResult.whenFailure { error in err.value = error }
        handler?.sendTCPForwardingRequest(.listen(host: "localhost", port: 1234), promise: promise)
        XCTAssertEqual(err.value as? ChannelError, .ioOnClosedChannel)
    }

    func testSecureEnclaveKeys() throws {
        // This is a quick end-to-end test that validates that we support secure enclave private keys
        // on appropriate platforms.
        #if canImport(Darwin)
        // If we can't create this key, we skip the test.
        let key: NIOSSHPrivateKey
        do {
            key = try .init(secureEnclaveP256Key: .init())
        } catch {
            return
        }

        // We use the Secure Enclave keys for everything, just because we can.
        var harness = TestHarness()
        harness.serverHostKeys = [key]
        harness.clientAuthDelegate = PrivateKeyClientAuth(key)
        harness.serverAuthDelegate = ExpectPublicKeyAuth(key.publicKey)

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Create a channel, again, just because we can.
        _ = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
        #endif
    }

    func testSupportClientInitiatedRekeying() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Initiate re-keying on the client.
        XCTAssertNoThrow(try self.channel.clientSSHHandler!._rekey())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // We should be able to send a message here.
        XCTAssertEqual(self.channel.activeServerChannels.count, 0)
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    func testSupportServerInitiatedRekeying() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Initiate re-keying on the server.
        XCTAssertNoThrow(try self.channel.serverSSHHandler!._rekey())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // We should be able to send a message here.
        XCTAssertEqual(self.channel.activeServerChannels.count, 0)
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    func testDelayedHostKeyValidation() throws {
        class DelayedValidationDelegate: NIOSSHClientServerAuthenticationDelegate {
            var validationCount = 0

            func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
                // Short delay here, but we'll be forced to wait.
                let eventLoopSelf = NIOLoopBoundBox(
                    self,
                    eventLoop: validationCompletePromise.futureResult.eventLoop
                )
                validationCompletePromise.futureResult.eventLoop.scheduleTask(in: .milliseconds(100)) {
                    eventLoopSelf.value.validationCount += 1
                    validationCompletePromise.succeed(())
                }
            }
        }

        let delegate = DelayedValidationDelegate()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = delegate

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // This will not be active yet! Advance time and interact again.
        XCTAssertEqual(delegate.validationCount, 0)
        self.channel.advanceTime(by: .milliseconds(100))
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(delegate.validationCount, 1)

        // We should be able to send a message here.
        XCTAssertEqual(self.channel.activeServerChannels.count, 0)
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    func testHostKeyRejection() throws {
        enum TestError: Error {
            case bang
        }

        struct RejectDelegate: NIOSSHClientServerAuthenticationDelegate {
            func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
                validationCompletePromise.fail(TestError.bang)
            }
        }

        let errorCatcher = ErrorLoggingHandler()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = RejectDelegate()

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(errorCatcher))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertThrowsError(try self.channel.interactInMemory()) { error in
            XCTAssertEqual(error as? TestError, .bang)
        }

        XCTAssertEqual(errorCatcher.errors.count, 1)
        XCTAssertEqual(errorCatcher.errors.first as? TestError, .bang)
    }

    func testCreateChannelBeforeIncompleteHandshakeFails() throws {
        enum TestError: Error {
            case bang
        }

        struct RejectDelegate: NIOSSHClientServerAuthenticationDelegate {
            func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
                validationCompletePromise.fail(TestError.bang)
            }
        }

        var harness = TestHarness()
        harness.clientServerAuthDelegate = RejectDelegate()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(ErrorClosingHandler()))

        // Get an early ref to the handler and try to create a child channel.
        let handler = self.channel.clientSSHHandler

        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: Channel.self)
        promise.futureResult.whenFailure { error in err.value = error }
        handler!.createChannel(promise, channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }
        XCTAssertNil(err.value)

        // Activation errors.
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertThrowsError(try self.channel.interactInMemory()) { error in
            XCTAssertEqual(error as? TestError, .bang)
        }
        self.channel.run()
        XCTAssertEqual(err.value as? ChannelError?, .eof)
    }

    func testCreateChannelAfterDisconnectFailsWithEventLoopTick() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Initiate disconnection on the client.
        XCTAssertNoThrow(try self.channel.clientSSHHandler!._disconnect())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Attempting to create a child channel should immediately fail.
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: Channel.self)
        promise.futureResult.whenFailure { error in err.value = error }
        self.channel.clientSSHHandler!.createChannel(promise, channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }
        self.channel.run()

        XCTAssertNotNil(err.value)
        XCTAssertEqual((err.value as? NIOSSHError)?.type, .creatingChannelAfterClosure)
    }

    func testCreateChannelAfterDisconnectFailsWithoutEventLoopTick() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Initiate disconnection on the client.
        XCTAssertNoThrow(try self.channel.clientSSHHandler!._disconnect())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Attempting to create a child channel should immediately fail.
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: Channel.self)
        promise.futureResult.whenFailure { error in err.value = error }
        self.channel.clientSSHHandler!.createChannel(promise, channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }
        self.channel.run()

        XCTAssertNotNil(err.value)
        XCTAssertEqual((err.value as? NIOSSHError)?.type, .creatingChannelAfterClosure)
    }

    func testHandshakeSuccess() throws {
        class ClientHandshakeHandler: ChannelInboundHandler {
            typealias InboundIn = Any

            let promise: EventLoopPromise<Void>

            init(promise: EventLoopPromise<Void>) {
                self.promise = promise
            }

            func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
                if event is UserAuthSuccessEvent {
                    self.promise.succeed(())
                }
            }
        }

        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        let handshaker = ClientHandshakeHandler(promise: promise)

        let harness = TestHarness()

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(handshaker))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertNoThrow(try promise.futureResult.wait())
    }

    func testServerDoesNotSendBanner() throws {
        class ClientHandshakeHandler: ChannelInboundHandler {
            typealias InboundIn = Any

            var promise: EventLoopPromise<Void>?

            init(promise: EventLoopPromise<Void>) {
                self.promise = promise
            }

            func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
                guard let promise = self.promise else { return }
                self.promise = nil

                if event is NIOUserAuthBannerEvent {
                    promise.fail(HandshakeFailure.missingBanner)
                } else if event is UserAuthSuccessEvent {
                    promise.succeed(())
                }
            }

            enum HandshakeFailure: Error {
                case missingBanner
            }
        }

        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        let handshaker = ClientHandshakeHandler(promise: promise)

        var harness = TestHarness()
        harness.serverAuthBanner = nil

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(handshaker))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertNoThrow(try promise.futureResult.wait())
    }

    func testCorrectBannerReceived() throws {
        class ClientHandshakeHandler: ChannelInboundHandler {
            typealias InboundIn = Any

            static let expectedAuthBannerMessage = "This is a demo user auth banner."
            static let expectedAuthBannerLanguageTag = "en"

            var promise: EventLoopPromise<(String, String)>?

            init(promise: EventLoopPromise<(String, String)>) {
                self.promise = promise
            }

            func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
                guard let promise = self.promise else { return }
                self.promise = nil

                if let event = event as? NIOUserAuthBannerEvent {
                    promise.succeed((event.message, event.languageTag))
                } else if event is UserAuthSuccessEvent {
                    promise.fail(HandshakeFailure.missingBanner)
                }
            }

            enum HandshakeFailure: Error {
                case missingBanner
            }
        }

        let promise = self.channel.client.eventLoop.makePromise(of: (String, String).self)
        let handshaker = ClientHandshakeHandler(promise: promise)

        var harness = TestHarness()
        harness.serverAuthBanner = .init(
            message: ClientHandshakeHandler.expectedAuthBannerMessage,
            languageTag: ClientHandshakeHandler.expectedAuthBannerLanguageTag
        )

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(handshaker))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        var banner = ("", "")
        XCTAssertNoThrow(banner = try promise.futureResult.wait())
        XCTAssertEqual(banner.0, ClientHandshakeHandler.expectedAuthBannerMessage)
        XCTAssertEqual(banner.1, ClientHandshakeHandler.expectedAuthBannerLanguageTag)
    }

    func testHandshakeFailure() throws {
        class ClientHandshakeHandler: ChannelInboundHandler {
            typealias InboundIn = Any

            let promise: EventLoopPromise<Void>

            init(promise: EventLoopPromise<Void>) {
                self.promise = promise
            }

            func errorCaught(context: ChannelHandlerContext, error: Error) {
                self.promise.fail(error)
            }
        }

        enum TestError: Error {
            case bang
        }

        struct BadPasswordDelegate: NIOSSHClientUserAuthenticationDelegate {
            func nextAuthenticationType(
                availableMethods: NIOSSHAvailableUserAuthenticationMethods,
                nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
            ) {
                nextChallengePromise.fail(TestError.bang)
            }
        }

        var harness = TestHarness()
        harness.clientAuthDelegate = BadPasswordDelegate()

        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        let handshaker = ClientHandshakeHandler(promise: promise)

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(handshaker))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertThrowsError(try promise.futureResult.wait()) { error in
            XCTAssertEqual(error as? TestError, TestError.bang)
        }
    }
}
