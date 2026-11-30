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

import XCTest

@testable import NIOSSH

final class ChildChannelStateMachineTests: XCTestCase {
    func testSendEOFAfterReceivingEOF() throws {
        var state = self.makeActiveChannel()
        try state.receiveChannelEOF(.init(recipientChannel: 1))
        XCTAssertFalse(state.sentEOF)

        try state.sendChannelEOF(.init(recipientChannel: 2))
        XCTAssertTrue(state.sentEOF)
    }

    func testRejectDuplicateLocalEOFBeforeReceivingEOF() throws {
        var state = self.makeActiveChannel()
        try state.sendChannelEOF(.init(recipientChannel: 2))

        XCTAssertThrowsError(try state.sendChannelEOF(.init(recipientChannel: 2))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }

        // Rejecting the duplicate must leave the peer's direction open.
        try state.receiveChannelEOF(.init(recipientChannel: 1))
    }

    private func makeActiveChannel() -> ChildChannelStateMachine {
        var state = ChildChannelStateMachine(localChannelID: 1)
        state.receiveChannelOpen(
            .init(type: .session, senderChannel: 2, initialWindowSize: 0, maximumPacketSize: 1)
        )
        state.sendChannelOpenConfirmation(
            .init(recipientChannel: 2, senderChannel: 1, initialWindowSize: 0, maximumPacketSize: 1)
        )
        return state
    }
}
