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

/// A delegate that validates whether a client trusts a server's host key.
///
/// During SSH key exchange, the server sends its host key. Implement
/// ``NIOSSHClientServerAuthenticationDelegate`` to validate that host key before the connection
/// proceeds.
public protocol NIOSSHClientServerAuthenticationDelegate {
    /// Validates whether the client trusts the server's host key.
    ///
    /// Succeed `validationCompletePromise` if you trust `hostKey`, or fail it if you don't.
    ///
    /// - Parameters:
    ///   - hostKey: The host key that the server presented.
    ///   - validationCompletePromise: A promise to succeed or fail based on whether the host key
    ///     is trusted.
    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>)
}
