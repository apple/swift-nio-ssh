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

import NIOCore

/// An opaque SSH payload ready for encryption.
///
/// ``NIOSSHTransportProtection`` implementations serialize ``NIOSSHEncryptablePayload`` using
/// `ByteBuffer.writeEncryptablePayload(_:)` without accessing internal `swift-nio-ssh` message
/// types.
public struct NIOSSHEncryptablePayload: Sendable {
    fileprivate var message: SSHMessage

    internal init(message: SSHMessage) {
        self.message = message
    }
}

extension ByteBuffer {
    /// Writes an encryptable SSH payload to this buffer.
    public mutating func writeEncryptablePayload(_ payload: NIOSSHEncryptablePayload) -> Int {
        self.writeSSHMessage(payload.message)
    }
}
