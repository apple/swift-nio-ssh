//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2020 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOCore

/// A delegate that supplies a sequence of SSH user authentication offers based on the methods a server accepts.
///
/// The user authentication state machine uses ``NIOSSHClientUserAuthenticationDelegate`` to advance
/// through authentication challenges. Because you respond by completing an `EventLoopPromise`, your
/// implementation can perform asynchronous work --- such as prompting someone for a password ---
/// rather than responding synchronously.
public protocol NIOSSHClientUserAuthenticationDelegate {
    /// Requests the next user authentication offer to send to the server.
    ///
    /// SwiftNIO SSH calls this method with the authentication methods the server accepts in
    /// `availableMethods`. Complete `nextChallengePromise` with the next authentication offer, or
    /// fail it if no more offers are available (which ends connection establishment).
    ///
    /// - Parameters:
    ///   - availableMethods: The authentication methods the server accepts.
    ///   - nextChallengePromise: An `EventLoopPromise` to fulfill with the next authentication offer.
    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    )
}
