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

import Crypto
import NIOCore
import XCTest

@testable import NIOSSH

func assertNoThrowWithValue<T>(
    _ body: @autoclosure () throws -> T,
    defaultValue: T? = nil,
    message: String? = nil,
    file: StaticString = #filePath,
    line: UInt = #line
) throws -> T {
    do {
        return try body()
    } catch {
        XCTFail("\(message.map { $0 + ": " } ?? "")unexpected error \(error) thrown", file: file, line: line)
        if let defaultValue = defaultValue {
            return defaultValue
        } else {
            throw error
        }
    }
}

// This algorithm is not secure, used only for testing purposes
struct InsecureEncryptionAlgorithm {
    static func encrypt(key: ByteBuffer, plaintext: ByteBuffer) -> ByteBuffer {
        var ciphertext = ByteBuffer()
        var plaintext = plaintext
        var key = key
        guard let k0 = key.readInteger(as: UInt32.self),
            let k1 = key.readInteger(as: UInt32.self),
            let k2 = key.readInteger(as: UInt32.self),
            let k3 = key.readInteger(as: UInt32.self)
        else {
            preconditionFailure("check key size")
        }

        while var block = plaintext.readSlice(length: 16) {
            guard var v0 = block.readInteger(as: UInt32.self),
                var v1 = block.readInteger(as: UInt32.self),
                var v2 = block.readInteger(as: UInt32.self),
                var v3 = block.readInteger(as: UInt32.self)
            else {
                preconditionFailure("check block size")
            }

            v0 = v0 ^ k0
            v1 = v1 ^ k1
            v2 = v2 ^ k2
            v3 = v3 ^ k3

            ciphertext.writeInteger(v0)
            ciphertext.writeInteger(v1)
            ciphertext.writeInteger(v2)
            ciphertext.writeInteger(v3)
        }
        return ciphertext
    }

    static func decrypt(key: ByteBuffer, ciphertext: ByteBuffer) -> ByteBuffer {
        var plaintext = ByteBuffer()
        var ciphertext = ciphertext
        var key = key
        guard let k0 = key.readInteger(as: UInt32.self),
            let k1 = key.readInteger(as: UInt32.self),
            let k2 = key.readInteger(as: UInt32.self),
            let k3 = key.readInteger(as: UInt32.self)
        else {
            preconditionFailure("check key size")
        }

        while var block = ciphertext.readSlice(length: 16) {
            guard var v0 = block.readInteger(as: UInt32.self),
                var v1 = block.readInteger(as: UInt32.self),
                var v2 = block.readInteger(as: UInt32.self),
                var v3 = block.readInteger(as: UInt32.self)
            else {
                preconditionFailure("check block size")
            }

            v0 = v0 ^ k0
            v1 = v1 ^ k1
            v2 = v2 ^ k2
            v3 = v3 ^ k3

            plaintext.writeInteger(v0)
            plaintext.writeInteger(v1)
            plaintext.writeInteger(v2)
            plaintext.writeInteger(v3)
        }

        return plaintext
    }
}

@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
class TestTransportProtection: NIOSSHTransportProtection {
    enum TestError: Error {
        case doubleDecode
    }

    static var cipherBlockSize: Int {
        16
    }

    static let tagLength = 32

    /// Overrides the MAC length reported to the packet parser by ``macBytes``, to test the parser's
    /// handling of a scheme's MAC length. The tag actually written and verified is always ``tagLength``
    /// bytes, so this is only useful for tests that stop before a whole packet is decrypted.
    var macBytesOverride: Int?

    var macBytes: Int {
        self.macBytesOverride ?? Self.tagLength
    }

    var lengthEncrypted: Bool {
        true
    }

    static var cipherName: String {
        "insecure-tiny-encription-cipher"
    }

    static var macName: String? {
        nil
    }

    static var keySizes: ExpectedKeySizes {
        .init(ivSize: 12, encryptionKeySize: 16, macKeySize: 16)
    }

    private var outboundEncryptionKey: ByteBuffer
    private var inboundEncryptionKey: ByteBuffer
    private var outboundMACKey: SymmetricKey
    private var inboundMACKey: SymmetricKey

    private var lastFirstBlock: ByteBufferView?

    required init(initialKeys: NIOSSHSessionKeys) {
        precondition(initialKeys.outboundEncryptionKey.bitCount == Self.keySizes.encryptionKeySize * 8)
        precondition(initialKeys.inboundEncryptionKey.bitCount == Self.keySizes.encryptionKeySize * 8)
        self.outboundEncryptionKey = initialKeys.outboundEncryptionKey.withUnsafeBytes {
            ByteBuffer(bytes: $0)
        }
        self.inboundEncryptionKey = initialKeys.inboundEncryptionKey.withUnsafeBytes {
            ByteBuffer(bytes: $0)
        }
        self.outboundMACKey = initialKeys.outboundMACKey
        self.inboundMACKey = initialKeys.inboundMACKey
    }

    func updateKeys(_ newKeys: NIOSSHSessionKeys) throws {
        precondition(newKeys.outboundEncryptionKey.bitCount == Self.keySizes.encryptionKeySize * 8)
        precondition(newKeys.inboundEncryptionKey.bitCount == Self.keySizes.encryptionKeySize * 8)
        self.outboundEncryptionKey = newKeys.outboundEncryptionKey.withUnsafeBytes {
            ByteBuffer(bytes: $0)
        }
        self.inboundEncryptionKey = newKeys.inboundEncryptionKey.withUnsafeBytes {
            ByteBuffer(bytes: $0)
        }
        self.outboundMACKey = newKeys.outboundMACKey
        self.inboundMACKey = newKeys.inboundMACKey
    }

    func decryptFirstBlock(_ source: inout ByteBuffer) throws {
        let index = source.readerIndex

        guard let ciphertextView = source.viewBytes(at: index, length: Self.cipherBlockSize),
            ciphertextView.count > 0, ciphertextView.count % Self.cipherBlockSize == 0
        else {
            // The only way this fails is if the payload doesn't match this encryption scheme.
            throw NIOSSHError.invalidEncryptedPacketLength
        }

        if self.lastFirstBlock == ciphertextView {
            throw TestError.doubleDecode
        }

        self.lastFirstBlock = ciphertextView

        let plaintext = InsecureEncryptionAlgorithm.decrypt(
            key: self.inboundEncryptionKey,
            ciphertext: ByteBuffer(bytes: ciphertextView)
        )

        source.setBytes(plaintext.readableBytesView, at: index)
    }

    func decryptAndVerifyRemainingPacket(_ source: inout ByteBuffer, sequenceNumber: UInt32) throws -> ByteBuffer {
        defer {
            self.lastFirstBlock = nil
        }

        guard var plaintext = source.readSlice(length: Self.cipherBlockSize) else {
            throw NIOSSHError.invalidEncryptedPacketLength
        }

        // First block is expected to be decoded by decodeFirstBlock
        if source.readableBytes > Self.tagLength {
            guard let ciphertext = source.readSlice(length: source.readableBytes - Self.tagLength),
                ciphertext.readableBytes > 0, ciphertext.readableBytes % Self.cipherBlockSize == 0
            else {
                // The only way this fails is if the payload doesn't match this encryption scheme.
                throw NIOSSHError.invalidEncryptedPacketLength
            }

            var tail = InsecureEncryptionAlgorithm.decrypt(key: self.inboundEncryptionKey, ciphertext: ciphertext)
            plaintext.writeBuffer(&tail)
        }

        guard let tagView = source.readSlice(length: Self.tagLength)?.readableBytesView else {
            throw NIOSSHError.invalidEncryptedPacketLength
        }

        guard
            HMAC<SHA256>.isValidAuthenticationCode(
                tagView,
                authenticating: plaintext.readableBytesView,
                using: self.inboundMACKey
            )
        else {
            preconditionFailure("authentication failure")
        }

        // First 4 bytes are length
        plaintext.moveReaderIndex(forwardBy: 4)
        let paddingLength = plaintext.readInteger(as: UInt8.self)!
        return plaintext.readSlice(length: plaintext.readableBytes - Int(paddingLength))!
    }

    func encryptPacket(_ destination: inout ByteBuffer, sequenceNumber: UInt32) throws {
        let packetLengthIndex = destination.readerIndex
        let encryptedBufferSize = destination.readableBytes

        let plaintextView = destination.viewBytes(at: packetLengthIndex, length: encryptedBufferSize)!
        let ciphertext = InsecureEncryptionAlgorithm.encrypt(
            key: self.outboundEncryptionKey,
            plaintext: ByteBuffer(bytes: plaintextView)
        )
        assert(ciphertext.readableBytes == encryptedBufferSize)

        var hmac = HMAC<SHA256>.init(key: self.outboundMACKey)
        hmac.update(data: plaintextView)

        // We now want to overwrite the portion of the bytebuffer that contains the plaintext with the ciphertext, and then append the tag.
        destination.setBytes(ciphertext.readableBytesView, at: packetLengthIndex)
        let tagLength = destination.writeBytes(hmac.finalize())
        precondition(tagLength == Self.tagLength, "Unexpected short tag")
    }
}

@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
final class OversizedMACTestTransportProtection: TestTransportProtection {
    override var macBytes: Int {
        65
    }
}

/// Reports successive values of ``macBytesSequence`` from `macBytes`, repeating the last one. The key exchange reads
/// `macBytes` once when it creates the scheme, and the packet parser once more when NEWKEYS arrives, so this lets a
/// test change the value at either point. The tag actually written and verified is always ``tagLength`` bytes.
@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
class MACLengthChangingTestTransportProtection: TestTransportProtection {
    class var macBytesSequence: [Int] {
        [Self.tagLength]
    }

    private var macBytesReads = 0

    override var macBytes: Int {
        let sequence = Self.macBytesSequence
        defer { self.macBytesReads += 1 }
        return sequence[min(self.macBytesReads, sequence.count - 1)]
    }
}

@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
final class MACLengthChangesBeforeNewKeysTestTransportProtection: MACLengthChangingTestTransportProtection {
    override class var macBytesSequence: [Int] {
        [Self.tagLength, -1]
    }
}

@available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
final class MACLengthChangesAfterNewKeysTestTransportProtection: MACLengthChangingTestTransportProtection {
    override class var macBytesSequence: [Int] {
        [Self.tagLength, Self.tagLength, -1]
    }
}

// MARK: - Key exchange helpers

/// Asserts that two ends of a key exchange agreed: same session ID, and each
/// side's inbound keys equal the other's outbound keys.
func assertKeyExchangeAgreed(
    _ first: KeyExchangeResult,
    _ second: KeyExchangeResult,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    XCTAssertEqual(first.sessionID, second.sessionID, file: file, line: line)
    XCTAssertEqual(first.keys.initialInboundIV, second.keys.initialOutboundIV, file: file, line: line)
    XCTAssertEqual(first.keys.initialOutboundIV, second.keys.initialInboundIV, file: file, line: line)
    XCTAssertEqual(first.keys.inboundEncryptionKey, second.keys.outboundEncryptionKey, file: file, line: line)
    XCTAssertEqual(first.keys.outboundEncryptionKey, second.keys.inboundEncryptionKey, file: file, line: line)
    XCTAssertEqual(first.keys.inboundMACKey, second.keys.outboundMACKey, file: file, line: line)
    XCTAssertEqual(first.keys.outboundMACKey, second.keys.inboundMACKey, file: file, line: line)
}

/// An SSH string (RFC 4251 section 5): a 4-byte big-endian length, then the bytes.
func sshString(_ bytes: some Sequence<UInt8>) -> [UInt8] {
    let body = Array(bytes)
    var buffer = ByteBufferAllocator().buffer(capacity: 4 + body.count)
    buffer.writeInteger(UInt32(body.count))
    buffer.writeBytes(body)
    return Array(buffer.readableBytesView)
}

/// Shorthands for the roles a key exchange test needs. These overload the
/// `SSHConnectionRole` cases of the same name, which take a configuration.
extension SSHConnectionRole {
    static func server(_ hostKeys: [NIOSSHPrivateKey]) -> SSHConnectionRole {
        .server(SSHServerConfiguration(hostKeys: hostKeys, userAuthDelegate: DenyAllServerAuthDelegate()))
    }

    static var client: SSHConnectionRole {
        .client(
            SSHClientConfiguration(
                userAuthDelegate: ExplodingAuthDelegate(),
                serverAuthDelegate: AcceptAllHostKeysDelegate()
            )
        )
    }
}
