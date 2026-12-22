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

/// Configuration for an SSH server.
public struct SSHServerConfiguration {
    /// The user authentication delegate for this server.
    public var userAuthDelegate: NIOSSHServerUserAuthenticationDelegate

    /// The global request delegate for this server.
    public var globalRequestDelegate: GlobalRequestDelegate

    /// The host keys for this server.
    public var hostKeys: [NIOSSHPrivateKey]

    /// The SSH banner to display to clients during authentication.
    public var banner: UserAuthBanner?

    /// The supported data encryption algorithms.
    public var transportProtectionSchemes: [NIOSSHTransportProtection.Type]

    /// The maximum channel data payload size, in bytes, that this peer accepts.
    ///
    /// This value is the SSH channel “maximum packet size” (RFC 4254 §5.1). The server advertises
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

    /// The maximum number of authentication requests the server processes per connection before disconnecting the client.
    ///
    /// Counts every `SSH_MSG_USERAUTH_REQUEST` message, including authentication probes. Defaults
    /// to `1024`; set to `Int.max` to effectively turn off the limit. This value must be positive:
    /// `0` or less disconnects every client on its first request.
    public var maxAuthAttempts: Int? = nil

    public init(
        hostKeys: [NIOSSHPrivateKey],
        userAuthDelegate: NIOSSHServerUserAuthenticationDelegate,
        globalRequestDelegate: GlobalRequestDelegate? = nil,
        banner: UserAuthBanner? = nil
    ) {
        self.init(
            hostKeys: hostKeys,
            userAuthDelegate: userAuthDelegate,
            globalRequestDelegate: globalRequestDelegate,
            banner: banner,
            transportProtectionSchemes: Constants.bundledTransportProtectionSchemes
        )
    }

    public init(
        hostKeys: [NIOSSHPrivateKey],
        userAuthDelegate: NIOSSHServerUserAuthenticationDelegate,
        globalRequestDelegate: GlobalRequestDelegate? = nil
    ) {
        self.init(
            hostKeys: hostKeys,
            userAuthDelegate: userAuthDelegate,
            globalRequestDelegate: globalRequestDelegate,
            banner: nil
        )
    }

    public init(
        hostKeys: [NIOSSHPrivateKey],
        userAuthDelegate: NIOSSHServerUserAuthenticationDelegate,
        globalRequestDelegate: GlobalRequestDelegate? = nil,
        banner: UserAuthBanner? = nil,
        transportProtectionSchemes: [NIOSSHTransportProtection.Type]
    ) {
        self.hostKeys = hostKeys
        self.userAuthDelegate = userAuthDelegate
        self.globalRequestDelegate = globalRequestDelegate ?? DefaultGlobalRequestDelegate()
        self.banner = banner
        self.transportProtectionSchemes = transportProtectionSchemes
    }
}

// The various delegates aren't required to be Sendable, so the config isn't sendable.
@available(*, unavailable)
extension SSHServerConfiguration: Sendable {}

// MARK: - UserAuthBanner

extension SSHServerConfiguration {
    /// A banner message that a server sends to a client during authentication.
    ///
    /// Clients display this ``UserAuthBanner`` to the person connecting unless explicitly
    /// configured to ignore banners.
    public struct UserAuthBanner: Sendable {
        // The message to be displayed by the client to the end user during authentication.
        // Note that control characters contained in the message might be filtered by
        // the client in accordance with RFC 4252.
        public var message: String

        /// The RFC 3066 language tag for the banner message.
        public var languageTag: String

        public init(message: String, languageTag: String) {
            self.message = message
            self.languageTag = languageTag
        }
    }
}
