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

/// An error that SwiftNIO SSH throws.
///
/// For extensibility, each ``NIOSSHError`` consists of two parts: an error type (an extensible,
/// enum-like value identifying the kind of error programmatically) and opaque diagnostic data that
/// isn't visible to your code but provides extra detail when logging the error.
///
/// Because of this design, ``NIOSSHError`` isn't `Equatable` --- only ``NIOSSHError/type`` is. Two
/// errors can share a type while having different underlying causes or diagnostic data. To compare
/// two ``NIOSSHError`` values, compare their ``NIOSSHError/type`` properties.
public struct NIOSSHError: Error {
    /// The type of this error, identifying the kind of error thrown.
    public var type: ErrorType

    private var diagnostics: String?
}

// MARK: - Internal helper functions for error construction.

// These are never inlined as they are inherently cold path functions.
extension NIOSSHError {
    @inline(never)
    internal static func invalidSSHMessage(reason: String) -> NIOSSHError {
        NIOSSHError(type: .invalidSSHMessage, diagnostics: reason)
    }

    @inline(never)
    internal static func weakSharedSecret(exchangeAlgorithm: String) -> NIOSSHError {
        NIOSSHError(type: .weakSharedSecret, diagnostics: exchangeAlgorithm)
    }

    internal static let invalidNonceLength = NIOSSHError(type: .invalidNonceLength, diagnostics: nil)

    internal static let invalidEncryptedPacketLength = NIOSSHError(
        type: .invalidEncryptedPacketLength,
        diagnostics: nil
    )

    internal static let invalidDecryptedPlaintextLength = NIOSSHError(
        type: .invalidDecryptedPlaintextLength,
        diagnostics: nil
    )

    internal static let invalidKeySize = NIOSSHError(type: .invalidKeySize, diagnostics: nil)

    internal static let insufficientPadding = NIOSSHError(type: .insufficientPadding, diagnostics: nil)

    internal static let excessPadding = NIOSSHError(type: .excessPadding, diagnostics: nil)

    @inline(never)
    internal static func unknownPublicKey(algorithm: String) -> NIOSSHError {
        NIOSSHError(type: .unknownPublicKey, diagnostics: algorithm)
    }

    @inline(never)
    internal static func unknownSignature(algorithm: String) -> NIOSSHError {
        NIOSSHError(type: .unknownSignature, diagnostics: algorithm)
    }

    @inline(never)
    internal static func invalidDomainParametersForKey(parameters: String) -> NIOSSHError {
        NIOSSHError(type: .invalidDomainParametersForKey, diagnostics: parameters)
    }

    internal static let invalidExchangeHashSignature = NIOSSHError(
        type: .invalidExchangeHashSignature,
        diagnostics: nil
    )

    internal static let invalidPacketFormat = NIOSSHError(type: .invalidPacketFormat, diagnostics: nil)

    @inline(never)
    internal static func protocolViolation(protocolName: String, violation: String) -> NIOSSHError {
        NIOSSHError(type: .protocolViolation, diagnostics: "Protocol \(protocolName) violated due to \(violation)")
    }

    internal static let keyExchangeNegotiationFailure = NIOSSHError(
        type: .keyExchangeNegotiationFailure,
        diagnostics: nil
    )

    @inline(never)
    internal static func unsupportedMACLength(cipherName: String, macBytes: Int) -> NIOSSHError {
        NIOSSHError(
            type: .keyExchangeNegotiationFailure,
            diagnostics:
                "transport protection \(cipherName) reports a MAC length of \(macBytes) bytes, outside the supported range 0...\(Constants.maximumMACLength)"
        )
    }

    @inline(never)
    internal static func unsupportedVersion(_ version: String) -> NIOSSHError {
        NIOSSHError(
            type: .unsupportedVersion,
            diagnostics: "Version \(version) offered by the remote peer is not supported"
        )
    }

    @inline(never)
    internal static func channelSetupRejected(reasonCode: UInt32, reason: String) -> NIOSSHError {
        NIOSSHError(type: .channelSetupRejected, diagnostics: "Reason: \(reasonCode) \(reason)")
    }

    @inline(never)
    internal static func flowControlViolation(currentWindow: UInt32, increment: UInt32) -> NIOSSHError {
        NIOSSHError(
            type: .flowControlViolation,
            diagnostics: "Window size \(currentWindow), bad increment \(increment)"
        )
    }

    internal static let creatingChannelAfterClosure = NIOSSHError(type: .creatingChannelAfterClosure, diagnostics: nil)

    internal static let tcpShutdown = NIOSSHError(type: .tcpShutdown, diagnostics: nil)

    internal static let invalidUserAuthSignature = NIOSSHError(type: .invalidUserAuthSignature, diagnostics: nil)

    @inline(never)
    internal static func unknownPacketType(diagnostic: String) -> NIOSSHError {
        NIOSSHError(type: .unknownPacketType, diagnostics: diagnostic)
    }

    internal static let unsupportedGlobalRequest = NIOSSHError(type: .unsupportedGlobalRequest, diagnostics: nil)

    internal static let unexpectedGlobalRequestResponse = NIOSSHError(
        type: .unexpectedGlobalRequestResponse,
        diagnostics: nil
    )

    internal static let missingGlobalRequestResponse = NIOSSHError(
        type: .missingGlobalRequestResponse,
        diagnostics: nil
    )

    internal static let globalRequestRefused = NIOSSHError(type: .globalRequestRefused, diagnostics: nil)

    @inline(never)
    internal static func remotePeerDoesNotSupportMessage(_ message: SSHMessage.UnimplementedMessage) -> NIOSSHError {
        NIOSSHError(type: .remotePeerDoesNotSupportMessage, diagnostics: "Sequence Number: \(message.sequenceNumber)")
    }

    @inline(never)
    internal static func invalidHostKeyForKeyExchange(expected: Substring, got actual: String.UTF8View) -> NIOSSHError {
        NIOSSHError(
            type: .invalidHostKeyForKeyExchange,
            diagnostics: "Expected \(String(expected)), got \(String(actual))"
        )
    }

    @inline(never)
    internal static func invalidOpenSSHPublicKey(reason: String) -> NIOSSHError {
        NIOSSHError(type: .invalidOpenSSHPublicKey, diagnostics: reason)
    }

    @inline(never)
    internal static func invalidCertificate(diagnostics: String) -> NIOSSHError {
        NIOSSHError(type: .invalidCertificate, diagnostics: diagnostics)
    }
}

// MARK: - NIOSSHError CustomStringConvertible conformance.

extension NIOSSHError: CustomStringConvertible {
    public var description: String {
        "NIOSSHError.\(self.type.description)\(self.diagnostics.map { ": \($0)" } ?? "")"
    }
}

// MARK: - Definition of NIOSSHError.ErrorType

extension NIOSSHError {
    /// The kinds of errors that SwiftNIO SSH can throw.
    public struct ErrorType {
        private enum Base: Hashable {
            case invalidSSHMessage
            case weakSharedSecret
            case invalidNonceLength
            case invalidEncryptedPacketLength
            case invalidDecryptedPlaintextLength
            case invalidKeySize
            case insufficientPadding
            case excessPadding
            case unknownPublicKey
            case unknownSignature
            case invalidDomainParametersForKey
            case invalidExchangeHashSignature
            case invalidPacketFormat
            case protocolViolation
            case keyExchangeNegotiationFailure
            case unsupportedVersion
            case channelSetupRejected
            case flowControlViolation
            case creatingChannelAfterClosure
            case tcpShutdown
            case invalidUserAuthSignature
            case unknownPacketType
            case unsupportedGlobalRequest
            case unexpectedGlobalRequestResponse
            case globalRequestRefused
            case missingGlobalRequestResponse
            case remotePeerDoesNotSupportMessage
            case invalidHostKeyForKeyExchange
            case invalidOpenSSHPublicKey
            case invalidCertificate
        }

        private var base: Base

        private init(_ base: Base) {
            self.base = base
        }

        /// An invalid SSH message arrived from the remote peer.
        public static let invalidSSHMessage: ErrorType = .init(.invalidSSHMessage)

        /// The key exchange process generated a weak shared secret.
        public static let weakSharedSecret: ErrorType = .init(.weakSharedSecret)

        /// The nonce length provided to a cipher is invalid for that cipher.
        public static let invalidNonceLength: ErrorType = .init(.invalidNonceLength)

        /// The encrypted packet has an invalid length for the negotiated encryption scheme.
        public static let invalidEncryptedPacketLength: ErrorType = .init(.invalidEncryptedPacketLength)

        /// The decrypted plaintext length isn't a multiple of the block size.
        public static let invalidDecryptedPlaintextLength: ErrorType = .init(.invalidDecryptedPlaintextLength)

        /// The generated key size is invalid for the encryption scheme.
        public static let invalidKeySize: ErrorType = .init(.invalidKeySize)

        /// A decrypted packet has insufficient padding.
        public static let insufficientPadding: ErrorType = .init(.insufficientPadding)

        /// A packet specifies more padding bytes than are present.
        public static let excessPadding: ErrorType = .init(.excessPadding)

        /// The provided public key type isn't recognized.
        public static let unknownPublicKey: ErrorType = .init(.unknownPublicKey)

        /// The provided signature type isn't recognized.
        public static let unknownSignature: ErrorType = .init(.unknownSignature)

        /// A parsed public key has invalid domain parameters for its key type.
        public static let invalidDomainParametersForKey: ErrorType = .init(.invalidDomainParametersForKey)

        /// Validation failed for the signature over the exchange hash.
        public static let invalidExchangeHashSignature: ErrorType = .init(.invalidExchangeHashSignature)

        /// The packet format is invalid.
        public static let invalidPacketFormat: ErrorType = .init(.invalidPacketFormat)

        /// The remote peer violated an SSH protocol requirement.
        public static let protocolViolation: ErrorType = .init(.protocolViolation)

        /// Key exchange negotiation found no compatible algorithms.
        public static let keyExchangeNegotiationFailure: ErrorType = .init(.keyExchangeNegotiationFailure)

        /// This implementation doesn't support the SSH version offered by the remote peer.
        public static let unsupportedVersion: ErrorType = .init(.unsupportedVersion)

        /// The remote peer rejected a request to set up a new channel.
        public static let channelSetupRejected: ErrorType = .init(.channelSetupRejected)

        /// The remote peer violated SSH flow control rules.
        public static let flowControlViolation: ErrorType = .init(.flowControlViolation)

        /// The caller tried to create an SSH channel after the SSH handler closed.
        public static let creatingChannelAfterClosure: ErrorType = .init(.creatingChannelAfterClosure)

        /// The TCP connection shut down without cleanly closing the SSH channel.
        public static let tcpShutdown: ErrorType = .init(.tcpShutdown)

        /// The signature provided during user authentication is invalid.
        public static let invalidUserAuthSignature: ErrorType = .init(.invalidUserAuthSignature)

        /// An unrecognized packet type arrived from the remote peer.
        public static let unknownPacketType: ErrorType = .init(.unknownPacketType)

        /// A global request was rejected because the peer doesn't support it.
        public static let unsupportedGlobalRequest: ErrorType = .init(.unsupportedGlobalRequest)

        /// An unexpected response to a global request arrived from the remote peer.
        public static let unexpectedGlobalRequestResponse: ErrorType = .init(.unexpectedGlobalRequestResponse)

        /// An expected response to a global request didn't arrive.
        public static let missingGlobalRequestResponse: ErrorType = .init(.missingGlobalRequestResponse)

        /// The remote peer refused a global request.
        public static let globalRequestRefused: ErrorType = .init(.globalRequestRefused)

        /// The remote peer sent an “unimplemented” message indicating it doesn't support a message from this endpoint.
        public static let remotePeerDoesNotSupportMessage: ErrorType = .init(.remotePeerDoesNotSupportMessage)

        /// The peer sent a host key that doesn't match the algorithm negotiated during key exchange.
        public static let invalidHostKeyForKeyExchange: ErrorType = .init(.invalidHostKeyForKeyExchange)

        /// Parsing the OpenSSH public key string failed.
        public static let invalidOpenSSHPublicKey: ErrorType = .init(.invalidOpenSSHPublicKey)

        /// A certificate failed validation.
        public static let invalidCertificate: ErrorType = .init(.invalidCertificate)
    }
}

// MARK: - NIOSSHError.ErrorType Hashable conformance

extension NIOSSHError.ErrorType: Hashable {}

// MARK: - NIOSSHError.ErrorType Sendable conformance

extension NIOSSHError.ErrorType: Sendable {}

// MARK: - NIOSSHError.ErrorType CustomStringConvertible conformance

extension NIOSSHError.ErrorType: CustomStringConvertible {
    public var description: String {
        String(describing: self.base)
    }
}
