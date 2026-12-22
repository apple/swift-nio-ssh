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

/// A scheme that encrypts and authenticates an SSH transport.
///
/// SSH supports several encryption schemes negotiated during the handshake to protect all SSH
/// packets. ``NIOSSHTransportProtection`` abstracts encryption and integrity protection so custom
/// schemes can be implemented externally.
///
/// Conforming types perform both encryption and integrity protection. For AEAD ciphers such as
/// AES-GCM, this is a single unified operation; for non-AEAD ciphers, the type encapsulates both
/// steps.
///
/// ### Key exchange
///
/// Transport protection schemes don't perform key exchange; instead, SwiftNIO SSH supplies the
/// resulting keys. Expect keys and initialization vectors to change over the lifetime of a
/// connection as SSH rekeys.
///
/// ### Negotiation
///
/// Although SSH negotiates cipher and MAC names separately, `swift-nio-ssh` treats them as a
/// unified pair because AEAD schemes such as AES-GCM combine both operations. Implementations that
/// support multiple MACs for one cipher expose separate conforming types for each supported variant.
///
/// ### Invariants
///
/// Conforming types **must not** expose unauthenticated plaintext other than the length field.
/// SwiftNIO SSH treats the length field as untrusted input.
public protocol NIOSSHTransportProtection: AnyObject {
    /// The wire name of the cipher portion of this transport protection scheme.
    static var cipherName: String { get }

    /// The wire name of the MAC portion of this transport protection scheme, or nil for AEAD schemes.
    ///
    /// Set this to `nil` for `@openssh.org`-style AEAD constructions that don't negotiate a
    /// separate MAC.
    static var macName: String? { get }

    /// The block size of the cipher in this protection scheme.
    static var cipherBlockSize: Int { get }

    /// The key sizes required for this protection scheme.
    static var keySizes: ExpectedKeySizes { get }

    /// The number of bytes consumed by the MAC.
    ///
    /// Must be between `0` and `64` inclusive and must not change. A negotiated scheme reporting any
    /// other value fails key exchange.
    var macBytes: Int { get }

    /// A Boolean value that indicates whether the packet length field is encrypted.
    ///
    /// When `false`, include the length field when calculating padding size.
    var lengthEncrypted: Bool { get }

    /// Creates a transport protection instance initialized with the specified session keys.
    init(initialKeys: NIOSSHSessionKeys) throws

    /// Updates the encryption and authentication keys after a rekey.
    func updateKeys(_ newKeys: NIOSSHSessionKeys) throws

    /// Decrypts the packet length field from the first cipher block.
    ///
    /// SwiftNIO SSH calls this method whenever `source` has at least `cipherBlockSize` readable
    /// bytes. On return, the first four bytes of `source` must contain the plaintext length. You
    /// can decrypt more bytes and store the result in `source`.
    ///
    /// SwiftNIO SSH always calls ``decryptAndVerifyRemainingPacket(_:sequenceNumber:)`` with the
    /// same buffer passed to `source`, so implementations can avoid storing partial decryption
    /// state separately.
    func decryptFirstBlock(_ source: inout ByteBuffer) throws

    /// Decrypts and verifies the remainder of the packet.
    ///
    /// SwiftNIO SSH calls this method once after each call to ``decryptFirstBlock(_:)``, and never
    /// without a preceding ``decryptFirstBlock(_:)`` call. Implementations decrypt the remaining
    /// data, verify packet integrity (throwing on failure), advance `source` past the consumed
    /// bytes, and return the packet body (excluding length, padding length, padding, and MAC).
    func decryptAndVerifyRemainingPacket(_ source: inout ByteBuffer, sequenceNumber: UInt32) throws -> ByteBuffer

    /// Encrypts an entire outbound packet in place.
    func encryptPacket(_ destination: inout ByteBuffer, sequenceNumber: UInt32) throws
}

extension NIOSSHTransportProtection {
    /// The block size for this cipher instance.
    var cipherBlockSize: Int {
        // We just delegate to the static.
        Self.cipherBlockSize
    }

    /// Returns this scheme's MAC length if the packet parser supports it.
    ///
    /// Keeping the MAC length within `0...Constants.maximumMACLength` ensures the parser's packet
    /// length arithmetic can't overflow. This method reads `macBytes` once so the returned value
    /// matches the checked value. Because the remote peer selects from offered schemes, an
    /// unsupported scheme fails the connection rather than trapping.
    ///
    /// - Throws: ``NIOSSHError/ErrorType/keyExchangeNegotiationFailure`` if `macBytes` is out of range.
    func validatedMACLength() throws -> UInt32 {
        let macBytes = self.macBytes
        guard (0...Constants.maximumMACLength).contains(macBytes) else {
            throw NIOSSHError.unsupportedMACLength(cipherName: Self.cipherName, macBytes: macBytes)
        }
        return UInt32(macBytes)
    }
}
