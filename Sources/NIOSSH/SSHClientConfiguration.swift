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
    /// The user authentication delegate to be used with this client.
    public var userAuthDelegate: NIOSSHClientUserAuthenticationDelegate

    /// The server authentication delegate to be used with this client.
    public var serverAuthDelegate: NIOSSHClientServerAuthenticationDelegate

    /// The global request delegate to be used with this client.
    public var globalRequestDelegate: GlobalRequestDelegate

    /// Supported data encryption algorithms
    public var transportProtectionSchemes: [NIOSSHTransportProtection.Type]

    /// The maximum size, in bytes, of a channel data payload this peer is willing to receive (the
    /// "maximum packet size" of an SSH channel, RFC 4254 §5.1). It is advertised to the remote peer
    /// when opening channels and bounds inbound encrypted packets. Defaults to `1 << 17` (128 KiB).
    ///
    /// The per-channel receive window we advertise is a fixed multiple of this value (64x), so raising
    /// this value raises the window proportionally. The window is stored as an `Int32`, meaning
    /// values above ~33 MiB (`Int32.max / 64`) saturate the window.
    ///
    /// - Precondition: Must be at least 32768 bytes, the uncompressed payload size
    ///   RFC 4253 §6.1 requires every implementation to support.
    /// - Precondition: Must be at most 2,147,482,555 bytes (just under 2 GiB). This leaves room
    ///   within `Int32.max` for SSH framing, padding and MAC.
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

    /// The host key algorithms this client offers to servers, most preferred first. Defaults to
    /// ``Constants/defaultHostKeyAlgorithms``.
    ///
    /// The server identifies itself using the first of these that it also supports. The default only contains plain host
    /// keys. To verify servers by OpenSSH host certificate, put certified algorithms first to prefer certificates, or
    /// leave the plain ones out to require them.
    ///
    /// Preferring certificates does not enforce them. An attacker in the path of the connection can advertise only
    /// plain host key algorithms, and the delegate is then asked about a plain host key. A client that offers both is
    /// only as secure as its delegate's handling of plain host keys.
    ///
    /// Only offer certified algorithms if your server authentication delegate checks certificates. SwiftNIO SSH does not
    /// decide whether a host certificate is trusted: see
    /// ``NIOSSHClientServerAuthenticationDelegate/validateHostKey(hostKey:validationCompletePromise:)``.
    public var hostKeyAlgorithms: [NIOSSHHostKeyAlgorithm] {
        get {
            self.hostKeyAlgorithmNames.map { NIOSSHHostKeyAlgorithm(name: $0) }
        }
        set {
            self.hostKeyAlgorithmNames = newValue.map { $0.name }
        }
    }

    /// The names of ``hostKeyAlgorithms``. We store these so that connections don't have to allocate a new array.
    internal private(set) var hostKeyAlgorithmNames = Self.defaultHostKeyAlgorithmNames

    private static let defaultHostKeyAlgorithmNames = Constants.defaultHostKeyAlgorithms.map { $0.name }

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
