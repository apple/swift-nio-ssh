//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import NIOCore

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// The RFC 4253 section 7.2 session key derivation, shared by every key
/// exchange method.
///
/// The methods differ only in how the shared secret `K` goes into the hasher:
/// the ECDH methods encode it as an `mpint`, and `mlkem768x25519-sha256`
/// encodes it as an SSH `string`. The caller supplies that step, and
/// everything after it is the same.
/// Which end of the exchange we are. The key derivation needs only this, not
/// a whole `SSHConnectionRole`.
internal enum SSHKeyExchangeSide {
    case client
    case server
}

internal struct SSHKeyDerivation<Hasher: HashFunction> {
    /// `HASH(K || H)`: the prefix every derived key starts with. We build it
    /// once and copy it per key, which the hasher's value semantics make free.
    private let baseHasher: Hasher

    private let sessionID: ByteBuffer

    /// - Parameters:
    ///   - exchangeHash: `H`.
    ///   - sessionID: the session identifier, which is `H` for a first key
    ///     exchange and the original `H` for every rekey after it.
    ///   - updateWithSharedSecret: writes `K` into a hasher in whichever
    ///     encoding this key exchange method uses.
    internal init(
        exchangeHash: Hasher.Digest,
        sessionID: ByteBuffer,
        updateWithSharedSecret: (inout Hasher) -> Void
    ) {
        var baseHasher = Hasher()
        updateWithSharedSecret(&baseHasher)
        exchangeHash.withUnsafeBytes { baseHasher.update(bufferPointer: $0) }

        self.baseHasher = baseHasher
        self.sessionID = sessionID
    }

    /// The six session keys: an IV, an encryption key and a MAC key for each
    /// direction, named from the point of view of `ourRole`.
    internal func sessionKeys(
        side: SSHKeyExchangeSide,
        expectedKeySizes: ExpectedKeySizes
    ) -> NIOSSHSessionKeys {
        let ivCToS = self.derivedKey(letter: UInt8(ascii: "A"), size: expectedKeySizes.ivSize)
        let ivSToC = self.derivedKey(letter: UInt8(ascii: "B"), size: expectedKeySizes.ivSize)
        let encCToS = self.derivedKey(letter: UInt8(ascii: "C"), size: expectedKeySizes.encryptionKeySize)
        let encSToC = self.derivedKey(letter: UInt8(ascii: "D"), size: expectedKeySizes.encryptionKeySize)
        let macCToS = self.derivedKey(letter: UInt8(ascii: "E"), size: expectedKeySizes.macKeySize)
        let macSToC = self.derivedKey(letter: UInt8(ascii: "F"), size: expectedKeySizes.macKeySize)

        switch side {
        case .client:
            return NIOSSHSessionKeys(
                initialInboundIV: ivSToC,
                initialOutboundIV: ivCToS,
                inboundEncryptionKey: SymmetricKey(data: encSToC),
                outboundEncryptionKey: SymmetricKey(data: encCToS),
                inboundMACKey: SymmetricKey(data: macSToC),
                outboundMACKey: SymmetricKey(data: macCToS)
            )
        case .server:
            return NIOSSHSessionKeys(
                initialInboundIV: ivCToS,
                initialOutboundIV: ivSToC,
                inboundEncryptionKey: SymmetricKey(data: encCToS),
                outboundEncryptionKey: SymmetricKey(data: encSToC),
                inboundMACKey: SymmetricKey(data: macCToS),
                outboundMACKey: SymmetricKey(data: macSToC)
            )
        }
    }

    /// One derived key.
    ///
    /// RFC 4253 section 7.2 defines these as
    /// `K1 = HASH(K || H || letter || session_id)`, extended when one digest
    /// isn't long enough with `K2 = HASH(K || H || K1)`,
    /// `K3 = HASH(K || H || K1 || K2)`, and so on. We'd ideally keep these
    /// out of unsecured memory, but there's no CryptoKit mechanism for that,
    /// so they end up on the heap.
    private func derivedKey(letter: UInt8, size: Int) -> [UInt8] {
        var hasher = self.baseHasher
        hasher.update(byte: letter)
        hasher.update(data: self.sessionID.readableBytesView)
        var out = Array(hasher.finalize())

        while out.count < size {
            var extend = self.baseHasher
            extend.update(data: out)
            out.append(contentsOf: extend.finalize())
        }

        return Array(out.prefix(size))
    }
}

extension HashFunction {
    internal mutating func update(byte: UInt8) {
        withUnsafeBytes(of: byte) { bytePtr in
            assert(bytePtr.count == 1)
            self.update(bufferPointer: bytePtr)
        }
    }

    /// Writes `K` as an SSH `string`: a 4-byte big-endian length, then the
    /// digest bytes as they are.
    ///
    /// Unlike an `mpint`, there's no leading zero added when the high bit is
    /// set and no leading zeros stripped. `mlkem768x25519-sha256` hashes a
    /// SHA-256 digest of the two component secrets, and OpenSSH encodes that
    /// digest as a string. Encoding it as an `mpint` instead only produces the
    /// same bytes when the digest's first byte is nonzero with its high bit
    /// clear, so about half of all connections to OpenSSH would fail with
    /// `invalidExchangeHashSignature`.
    ///
    /// https://github.com/openssh/openssh-portable/blob/ebdaacf4907033af1cbf1fef593436081dcd67a7/kexmlkem768x25519.c#L152-L156
    internal mutating func updateAsSSHString<D: Crypto.Digest>(sharedSecret: D) {
        var lengthBE = UInt32(D.byteCount).bigEndian
        withUnsafeBytes(of: &lengthBE) { self.update(bufferPointer: $0) }
        sharedSecret.withUnsafeBytes { self.update(bufferPointer: $0) }
    }
}
