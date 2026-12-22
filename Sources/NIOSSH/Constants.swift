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

    /// The default maximum channel data payload size, in bytes, advertised to remote peers.
    ///
    /// Represents the SSH channel “maximum packet size” (RFC 4254 §5.1). The RFC doesn't set a
    /// maximum. Used when a connection doesn't override `maximumPacketSize` on its configuration.
    static let defaultMaximumChannelPacketSize: Int = 1 << 17

    /// The smallest configurable channel maximum packet size.
    ///
    /// RFC 4253 §6.1 requires every implementation to process an uncompressed payload of 32,768
    /// bytes, so advertising less claims this endpoint can't handle a spec-compliant peer.
    static let minimumChannelPacketSize: Int = 32768

    /// Headroom, in bytes, for SSH binary packet framing and padding around a maximum-size payload.
    ///
    /// An inbound packet's `packet_length` (RFC 4253 §6) can exceed the configured maximum channel
    /// packet size by up to this amount.
    static let packetFramingHeadroom: UInt32 = 1024

    /// The largest MAC, in bytes, that a transport protection scheme can append to a packet.
    ///
    /// Covers every MAC defined for SSH: the largest, `hmac-sha2-512`, is 64 bytes, while the
    /// bundled AES-GCM schemes use 16 bytes. A negotiated scheme reporting a larger `macBytes`
    /// fails key exchange.
    static let maximumMACLength: Int = 64

    /// The maximum configurable channel packet size (just under 2 GiB).
    ///
    /// The largest inbound packet the parser handles is this value, plus ``packetFramingHeadroom``,
    /// plus up to ``maximumMACLength`` bytes of MAC, plus the 4-byte `packet_length` field. This
    /// bound keeps the total within `Int32.max`, so the parser's length arithmetic --- including
    /// conversions to `Int` --- can't overflow on any platform, including 32-bit platforms. Larger
    /// values have little benefit because the per-channel receive window is an `Int32` and can't
    /// hold a single packet larger than `Int32.max`.
    static let maximumChannelPacketSize: UInt32 =
        UInt32(Int32.max) - UInt32(MemoryLayout<UInt32>.size) - packetFramingHeadroom - UInt32(maximumMACLength)

    /// The advertised per-channel receive window as a multiple of the maximum packet size.
    ///
    /// Matches the multiplier that OpenSSH uses so the window stays coupled to the packet size.
    static let channelWindowSizePacketMultiple = 64

    public static let bundledTransportProtectionSchemes: [(NIOSSHTransportProtection & _NIOSSHSendableMetatype).Type] =
        [
            AES256GCMOpenSSHTransportProtection.self, AES128GCMOpenSSHTransportProtection.self,
        ]

    /// The default maximum number of authentication requests a server processes per connection.
    ///
    /// Default value for `SSHServerConfiguration.maxAuthAttempts`: the maximum number of
    /// `SSH_MSG_USERAUTH_REQUEST` messages a server processes on a single connection before
    /// disconnecting the client.
    static let defaultMaxAuthAttempts = 1024
}
