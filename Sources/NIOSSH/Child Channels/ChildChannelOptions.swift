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

/// Channel options specific to SSH child channels.
///
/// Some standard NIO `ChannelOptions` are also valid on `SSHChildChannel` instances.
public struct SSHChildChannelOptions: Sendable {
    /// An option that queries the locally assigned channel number.
    ///
    /// See ``SSHChildChannelOptions/Types/LocalChannelIdentifierOption``.
    public static let localChannelIdentifier: SSHChildChannelOptions.Types.LocalChannelIdentifierOption = .init()

    /// An option that queries the channel number assigned by the remote peer.
    ///
    /// See ``SSHChildChannelOptions/Types/RemoteChannelIdentifierOption``.
    public static let remoteChannelIdentifier: SSHChildChannelOptions.Types.RemoteChannelIdentifierOption = .init()

    /// An option that queries the SSH channel type.
    ///
    /// See ``SSHChildChannelOptions/Types/SSHChannelTypeOption``.
    public static let sshChannelType: SSHChildChannelOptions.Types.SSHChannelTypeOption = .init()

    /// An option that queries the maximum packet size reported by the remote peer.
    ///
    /// See ``SSHChildChannelOptions/Types/PeerMaximumMessageLengthOption``.
    public static let peerMaximumMessageLength: SSHChildChannelOptions.Types.PeerMaximumMessageLengthOption = .init()
}

extension SSHChildChannelOptions {
    /// A namespace for SSH child channel option types.
    ///
    /// Contains the concrete `ChannelOption` types exposed through ``SSHChildChannelOptions``.
    public enum Types: Sendable {}
}

extension SSHChildChannelOptions.Types {
    /// An option that queries the locally assigned channel number for a channel.
    public struct LocalChannelIdentifierOption: ChannelOption, Sendable {
        public typealias Value = UInt32

        public init() {}
    }

    /// An option that queries the channel number assigned by the remote peer for a channel.
    public struct RemoteChannelIdentifierOption: ChannelOption, Sendable {
        public typealias Value = UInt32?

        public init() {}
    }

    /// An option that queries the SSH channel type for a channel.
    public struct SSHChannelTypeOption: ChannelOption, Sendable {
        public typealias Value = SSHChannelType

        public init() {}
    }

    /// An option that queries the maximum packet size reported by the remote peer for a channel.
    public struct PeerMaximumMessageLengthOption: ChannelOption, Sendable {
        public typealias Value = UInt32

        public init() {}
    }
}
