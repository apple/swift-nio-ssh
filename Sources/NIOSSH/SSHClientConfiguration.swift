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

/// Configuration for an SSH client.
public struct SSHClientConfiguration {
    /// The user authentication delegate for this client.
    public var userAuthDelegate: NIOSSHClientUserAuthenticationDelegate

    /// The server authentication delegate for this client.
    public var serverAuthDelegate: NIOSSHClientServerAuthenticationDelegate

    /// The global request delegate for this client.
    public var globalRequestDelegate: GlobalRequestDelegate

    /// The supported data encryption algorithms.
    public var transportProtectionSchemes: [NIOSSHTransportProtection.Type]

    /// The maximum channel data payload size, in bytes, that this peer accepts.
    ///
    /// This value is the SSH channel “maximum packet size” (RFC 4254 §5.1). The client advertises
    /// it to the remote peer when opening channels and uses it to bound inbound encrypted packets.
    /// Defaults to `1 << 17` (128 KiB).
    ///
    /// The advertised per-channel receive window is a fixed multiple of this value (64×), so
    /// raising this value raises the window proportionally. Because the window is stored as an
    /// `Int32`, values above approximately 33 MiB (`Int32.max / 64`) saturate the window.
    ///
    /// - Precondition: Must be at least 32,768 bytes, the uncompressed payload size that RFC 4253
    ///   §6.1 requires every implementation to support.
    /// - Precondition: Must be at most 2,147,482,555 bytes (just under 2 GiB), leaving room within
    ///   `Int32.max` for SSH framing, padding, and MAC.
    public var maximumPacketSize: Int = Constants.defaultMaximumChannelPacketSize {
        didSet {
            precondition(
                self.maximumPacketSize >= Constants.minimumChannelPacketSize,
                "maximumPacketSize must be at least \(Constants.minimumChannelPacketSize) bytes (RFC 4253 §6.1)"
            )
            precondition(
                self.maximumPacketSize <= Constants.maximumChannelPacketSize,
                "maximumPacketSize must be at most \(Constants.maximumChannelPacketSize) bytes"
            )
        }
    }

    public init(
        userAuthDelegate: NIOSSHClientUserAuthenticationDelegate,
        serverAuthDelegate: NIOSSHClientServerAuthenticationDelegate,
        globalRequestDelegate: GlobalRequestDelegate? = nil
    ) {
        self.init(
            userAuthDelegate: userAuthDelegate,
            serverAuthDelegate: serverAuthDelegate,
            globalRequestDelegate: globalRequestDelegate,
            transportProtectionSchemes: Constants.bundledTransportProtectionSchemes
        )
    }

    public init(
        userAuthDelegate: NIOSSHClientUserAuthenticationDelegate,
        serverAuthDelegate: NIOSSHClientServerAuthenticationDelegate,
        globalRequestDelegate: GlobalRequestDelegate? = nil,
        transportProtectionSchemes: [NIOSSHTransportProtection.Type]
    ) {
        self.userAuthDelegate = userAuthDelegate
        self.serverAuthDelegate = serverAuthDelegate
        self.globalRequestDelegate = globalRequestDelegate ?? DefaultGlobalRequestDelegate()
        self.transportProtectionSchemes = transportProtectionSchemes
    }
}

// The various delegates aren't required to be Sendable, so the config isn't sendable.
@available(*, unavailable)
extension SSHClientConfiguration: Sendable {}
