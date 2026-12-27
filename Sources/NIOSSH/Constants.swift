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

public enum Constants: Sendable {
    static let version = "SSH-2.0-SwiftNIOSSH_1.0"

    /// The default maximum size, in bytes, of a channel data payload that we advertise we are
    /// willing to receive (the "maximum packet size" of an SSH channel, RFC 4254 §5.1). The RFC
    /// does not set a maximum. Used when a connection does not override it via `maximumPacketSize`
    /// on its configuration.
    static let defaultMaximumChannelPacketSize: Int = 1 << 17

    /// The smallest channel "maximum packet size" we permit a connection to be configured with.
    /// RFC 4253 §6.1 requires every implementation to be able to process an uncompressed payload of
    /// 32768 bytes, so advertising less than this would claim we cannot handle a spec-compliant peer.
    static let minimumChannelPacketSize: Int = 32768

    /// Headroom, in bytes, for the SSH binary packet framing and padding (RFC 4253 §6) that wraps a
    /// maximum-size channel data payload. An inbound packet's `packet_length` may exceed the
    /// configured maximum channel packet size by up to this much.
    static let packetFramingHeadroom: UInt32 = 1024

    /// The largest MAC, in bytes, that a transport protection scheme may append to a packet. This
    /// covers every MAC defined for SSH: the largest, hmac-sha2-512, is 64 bytes. The bundled AES-GCM
    /// schemes use 16. A negotiated scheme reporting a larger `macBytes` fails the key exchange.
    static let maximumMACLength: Int = 64

    /// The maximum configurable channel packet size (just under 2 GiB).
    ///
    /// The largest inbound packet the parser handles is this, plus ``packetFramingHeadroom``, plus up
    /// to ``maximumMACLength`` bytes of MAC, plus the 4-byte `packet_length` field. This bound keeps that
    /// total within `Int32.max`, so the parser's length arithmetic, including its conversions to `Int`,
    /// cannot overflow on any platform, 32-bit ones included. Values much above this would be of little
    /// use in any case: the per-channel receive window is an `Int32`, so it could not hold even one
    /// packet larger than `Int32.max`.
    static let maximumChannelPacketSize: UInt32 =
        UInt32(Int32.max) - UInt32(MemoryLayout<UInt32>.size) - packetFramingHeadroom - UInt32(maximumMACLength)

    /// The per-channel receive window we advertise, as a multiple of the maximum packet size, so the
    /// two stay coupled. Matches the multiplier used by OpenSSH.
    static let channelWindowSizePacketMultiple = 64

    public static let bundledTransportProtectionSchemes: [(NIOSSHTransportProtection & SendableMetatype).Type] =
        [
            AES256GCMOpenSSHTransportProtection.self, AES128GCMOpenSSHTransportProtection.self,
        ]

    /// The host key algorithms a client offers by default, most preferred first. These are all plain host keys: clients
    /// have to ask for host certificates with ``SSHClientConfiguration/hostKeyAlgorithms``.
    public static let defaultHostKeyAlgorithms: [NIOSSHHostKeyAlgorithm] = [
        .ed25519, .ecdsaP384, .ecdsaP256, .ecdsaP521,
    ]

    /// The default value for `SSHServerConfiguration.maxAuthAttempts`: the maximum number of
    /// `SSH_MSG_USERAUTH_REQUEST` messages a server processes on a single connection before
    /// disconnecting the client.
    static let defaultMaxAuthAttempts = 1024
}
