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

/// A delegate that authorizes SSH clients on a server.
///
/// The user authentication state machine uses ``NIOSSHServerUserAuthenticationDelegate`` to
/// evaluate authentication challenges. Because you respond by completing an `EventLoopPromise`,
/// your implementation can perform asynchronous work --- such as reading files from disk ---
/// rather than responding synchronously.
///
/// Multiple authentication requests can be in flight at once, and your implementation must respond
/// to them in order. SwiftNIO SSH doesn't enforce this ordering automatically.
public protocol NIOSSHServerUserAuthenticationDelegate {
    /// The authentication methods this delegate accepts.
    var supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods { get }

    /// Evaluates a received user authentication request.
    ///
    /// - Parameters:
    ///   - request: The received user authentication request.
    ///   - responsePromise: An `EventLoopPromise` to complete with the outcome of the authentication
    ///     attempt.
    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    )
}
