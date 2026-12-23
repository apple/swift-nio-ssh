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

import Crypto
import Dispatch
import NIOCore

#if canImport(CDispatch)
import CDispatch
#endif

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Bionic)
import Bionic
#elseif canImport(Musl)
import Musl
#endif

/// An SSH public key combined with an SSH certificate.
///
/// SSH uses a simple, nonstandard form of certificate-based authentication defined by OpenSSH in
/// [`PROTOCOL.certkeys`](https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.certkeys?annotate=HEAD).
///
/// Unlike X.509 certificates, SSH certificates are simpler, carry less information, and can't be
/// “chained” beyond a leaf key and a certificate authority (CA). Enterprises often use them to tie
/// key issuance to access control policies.
///
/// Because SSH certificates appear on the wire as a specialized public key type, SwiftNIO SSH
/// doesn't pass ``NIOSSHCertifiedPublicKey`` directly across its interfaces. Instead, you can
/// unwrap a ``NIOSSHPublicKey`` using ``init(_:)`` to check at runtime whether it's certified, and
/// wrap a ``NIOSSHCertifiedPublicKey`` into a ``NIOSSHPublicKey`` using
/// ``NIOSSHPublicKey/init(_:)``.
public struct NIOSSHCertifiedPublicKey {
    /// A random bitstring provided by the certificate authority to defend against hash-collision attacks.
    ///
    /// Typically 16 or 32 bytes long.
    public var nonce: ByteBuffer {
        get {
            self.backing.nonce
        }
        set {
            self.ensureUniqueStorage()
            self.backing.nonce = newValue
        }
    }

    /// An optional serial number assigned by the certificate authority.
    ///
    /// Certificate authorities aren't required to number certificates and can set this field to `0`.
    public var serial: UInt64 {
        get {
            self.backing.serial
        }
        set {
            self.ensureUniqueStorage()
            self.backing.serial = newValue
        }
    }

    /// The role that this certificate authorizes.
    public var type: CertificateType {
        get {
            self.backing.type
        }
        set {
            self.ensureUniqueStorage()
            self.backing.type = newValue
        }
    }

    /// The base public key associated with this certified public key.
    public var key: NIOSSHPublicKey {
        get {
            self.backing.key
        }
        set {
            self.ensureUniqueStorage()
            self.backing.key = newValue
        }
    }

    /// A free-form text identifier set by the certificate authority when signing the certificate.
    ///
    /// Usually identifies the identity principal.
    public var keyID: String {
        get {
            self.backing.keyID
        }
        set {
            self.ensureUniqueStorage()
            self.backing.keyID = newValue
        }
    }

    /// The principals for which this certified key is valid.
    ///
    /// For ``NIOSSHCertifiedPublicKey/CertificateType/host`` certificates, these are hostnames.
    /// For ``NIOSSHCertifiedPublicKey/CertificateType/user`` certificates, these are usernames.
    /// When empty, the certificate is valid for _any_ principal of the certificate's type.
    public var validPrincipals: [String] {
        get {
            self.backing.validPrincipals
        }
        set {
            self.ensureUniqueStorage()
            self.backing.validPrincipals = newValue
        }
    }

    /// The earliest time at which this certificate is valid, in seconds since 1970-01-01 00:00:00 UTC.
    public var validAfter: UInt64 {
        get {
            self.backing.validAfter
        }
        set {
            self.ensureUniqueStorage()
            self.backing.validAfter = newValue
        }
    }

    /// One second after the latest time at which this certificate is valid, in seconds since 1970-01-01 00:00:00 UTC.
    public var validBefore: UInt64 {
        get {
            self.backing.validBefore
        }
        set {
            self.ensureUniqueStorage()
            self.backing.validBefore = newValue
        }
    }

    /// Critical options that restrict the default permissions of this certificate.
    ///
    /// Most commonly used for ``NIOSSHCertifiedPublicKey/CertificateType/user`` certificates.
    /// Implementations must reject certificates containing unrecognized critical options. SwiftNIO
    /// SSH doesn't enforce these options itself; instead, the validation API lets you specify which
    /// options your implementation checks.
    ///
    /// The specification defines two critical options, usable only for
    /// ``NIOSSHCertifiedPublicKey/CertificateType/user`` certificates:
    ///
    /// - `force-command`: A command that runs whenever this certificate authenticates a session,
    ///   replacing any command the client selected.
    /// - `source-address`: A comma-separated list of valid CIDR source addresses for connections
    ///   using this certificate.
    public var criticalOptions: [String: String] {
        get {
            self.backing.criticalOptions
        }
        set {
            self.ensureUniqueStorage()
            self.backing.criticalOptions = newValue
        }
    }

    /// Noncritical extensions that enable extra features for a certified key.
    ///
    /// Implementations can safely ignore unrecognized extensions. SwiftNIO SSH doesn't act on
    /// extensions; your application is responsible for handling them.
    public var extensions: [String: String] {
        get {
            self.backing.extensions
        }
        set {
            self.ensureUniqueStorage()
            self.backing.extensions = newValue
        }
    }

    /// The certificate authority public key corresponding to the private key that signed this certificate.
    public var signatureKey: NIOSSHPublicKey {
        get {
            self.backing.signatureKey
        }
        set {
            self.ensureUniqueStorage()
            self.backing.signatureKey = newValue
        }
    }

    /// The signature over this certificate.
    public var signature: NIOSSHSignature {
        get {
            self.backing.signature
        }
        set {
            self.ensureUniqueStorage()
            self.backing.signature = newValue
        }
    }

    /// The class-based backing storage.
    private var backing: Backing

    public init(
        nonce: ByteBuffer,
        serial: UInt64,
        type: CertificateType,
        key: NIOSSHPublicKey,
        keyID: String,
        validPrincipals: [String],
        validAfter: UInt64,
        validBefore: UInt64,
        criticalOptions: [String: String],
        extensions: [String: String],
        signatureKey: NIOSSHPublicKey,
        signature: NIOSSHSignature
    ) throws {
        self.backing = try Backing(
            nonce: nonce,
            serial: serial,
            type: type,
            key: key,
            keyID: keyID,
            validPrincipals: validPrincipals,
            validAfter: validAfter,
            validBefore: validBefore,
            criticalOptions: criticalOptions,
            extensions: extensions,
            signatureKey: signatureKey,
            signature: signature
        )
    }

    /// Creates a certified public key by unwrapping a public key, returning nil if it isn't certified.
    ///
    /// Not all ``NIOSSHPublicKey`` values contain a ``NIOSSHCertifiedPublicKey``; this initializer
    /// returns `nil` when `key` isn't certified.
    public init?(_ key: NIOSSHPublicKey) {
        guard case .certified(let base) = key.backingKey else {
            return nil
        }

        self = base
    }
}

// `NIOSSHCertifiedPublicKey` implements copy on write (CoW) and is therefore `Sendable`
extension NIOSSHCertifiedPublicKey: @unchecked Sendable {}

extension NIOSSHCertifiedPublicKey {
    /// Validates that this certified public key satisfies the specified criteria and returns its critical options.
    ///
    /// This method checks the following criteria:
    ///
    /// 1. The certificate is signed by one of `allowedAuthoritySigningKeys` with a valid signature.
    /// 2. The certificate matches the expected `type`.
    /// 3. The certificate attests to `principal` (or has an empty ``validPrincipals`` list).
    /// 4. The current time falls within the certificate's validity window.
    /// 5. Every critical option on the certificate appears in `acceptableCriticalOptions`.
    ///
    /// When all checks pass, this method returns the certificate's critical options. It doesn't
    /// validate the option values; you must validate them yourself to avoid security flaws.
    ///
    /// - Parameters:
    ///   - principal: The principal that this certificate must attest to (the requested username or
    ///     the connected hostname).
    ///   - type: The expected certificate type.
    ///   - allowedAuthoritySigningKeys: The signing keys of trusted certificate authorities.
    ///   - acceptableCriticalOptions: The critical options that your implementation understands and
    ///     validates after this method returns.
    /// - Returns: The certificate's critical options.
    /// - Throws: ``NIOSSHError`` if the certificate fails validation.
    public func validate(
        principal: String,
        type: CertificateType,
        allowedAuthoritySigningKeys: [NIOSSHPublicKey],
        acceptableCriticalOptions: [String] = []
    ) throws -> [String: String] {
        // Before we do any computation on values in this certificate, we first need to do the cryptographic
        // validation, to avoid the cryptographic doom principle. First, check if the signing key is in our allowed
        // set: second, validate the signature.
        guard allowedAuthoritySigningKeys.contains(self.signatureKey) else {
            throw NIOSSHError.invalidCertificate(
                diagnostics: "Certificate was not signed by one of the allowed principals"
            )
        }

        guard self.signatureKey.isValidSignature(self.signature, for: self.signableBytes) else {
            throw NIOSSHError.invalidCertificate(diagnostics: "Signature is not valid for this certificate")
        }

        guard self.type == type else {
            throw NIOSSHError.invalidCertificate(diagnostics: "Certificate is of unexpected type")
        }

        // There's a special case: no principals means valid for any principal
        guard self.validPrincipals.count == 0 || self.validPrincipals.contains(principal) else {
            throw NIOSSHError.invalidCertificate(diagnostics: "Certificate is not valid for this principal")
        }

        // This can only be negative if we're in a terribly misconfigured system, so we can safely just turn this directly
        // into a UInt64.
        let now = DispatchWallTime.now()
        let validAfter = DispatchWallTime(secondsSinceEpoch: self.validAfter)
        let validBefore = DispatchWallTime(secondsSinceEpoch: self.validBefore)
        guard validAfter <= now, validBefore > now else {
            throw NIOSSHError.invalidCertificate(diagnostics: "Certificate is no longer valid")
        }

        for criticalOption in self.criticalOptions.keys {
            guard acceptableCriticalOptions.contains(criticalOption) else {
                throw NIOSSHError.invalidCertificate(diagnostics: "Unsupported critical option present")
            }
        }

        return self.criticalOptions
    }

    internal var signableBytes: ByteBuffer {
        var bytes = ByteBufferAllocator().buffer(capacity: 2048)
        bytes.writeSignableBytes(self)
        return bytes
    }

    static let p256KeyPrefix = "ecdsa-sha2-nistp256-cert-v01@openssh.com".utf8

    static let p384KeyPrefix = "ecdsa-sha2-nistp384-cert-v01@openssh.com".utf8

    static let p521KeyPrefix = "ecdsa-sha2-nistp521-cert-v01@openssh.com".utf8

    static let ed25519KeyPrefix = "ssh-ed25519-cert-v01@openssh.com".utf8

    internal var keyPrefix: String.UTF8View {
        switch self.key.backingKey {
        case .ed25519:
            return Self.ed25519KeyPrefix
        case .ecdsaP256:
            return Self.p256KeyPrefix
        case .ecdsaP384:
            return Self.p384KeyPrefix
        case .ecdsaP521:
            return Self.p521KeyPrefix
        case .certified:
            preconditionFailure("base key cannot be certified")
        }
    }

    internal func isValidSignature<DigestBytes: Digest>(_ signature: NIOSSHSignature, for digest: DigestBytes) -> Bool {
        self.key.isValidSignature(signature, for: digest)
    }

    internal func isValidSignature(_ signature: NIOSSHSignature, for bytes: ByteBuffer) -> Bool {
        self.key.isValidSignature(signature, for: bytes)
    }

    internal func isValidSignature(_ signature: NIOSSHSignature, for payload: UserAuthSignablePayload) -> Bool {
        self.key.isValidSignature(signature, for: payload)
    }

    internal static func baseKeyPrefixForKeyPrefix<Bytes: Collection>(_ prefix: Bytes) throws -> String.UTF8View
    where Bytes.Element == UInt8 {
        if prefix.elementsEqual(Self.ed25519KeyPrefix) {
            return NIOSSHPublicKey.ed25519PublicKeyPrefix
        } else if prefix.elementsEqual(Self.p256KeyPrefix) {
            return NIOSSHPublicKey.ecdsaP256PublicKeyPrefix
        } else if prefix.elementsEqual(Self.p384KeyPrefix) {
            return NIOSSHPublicKey.ecdsaP384PublicKeyPrefix
        } else if prefix.elementsEqual(Self.p521KeyPrefix) {
            return NIOSSHPublicKey.ecdsaP521PublicKeyPrefix
        } else {
            throw NIOSSHError.unknownPublicKey(algorithm: String(decoding: prefix, as: UTF8.self))
        }
    }
}

extension NIOSSHCertifiedPublicKey: Hashable {}

extension NIOSSHCertifiedPublicKey: CustomDebugStringConvertible {
    public var debugDescription: String {
        // Slightly hacky multiline string to try to keep things
        // clear.
        "NIOSSHCertifiedPublicKey(nonce: \(self.nonce), serial: \(self.serial), type: \(self.type), "
            + "key: \(self.key), keyID: \(self.keyID), validPrincipals: \(self.validPrincipals), "
            + "validAfter: \(self.validAfter), validBefore: \(self.validBefore), "
            + "criticalOptions: \(self.criticalOptions), extensions: \(self.extensions), "
            + "signatureKey: \(self.signatureKey), signature: \(self.signature))"
    }
}

extension NIOSSHCertifiedPublicKey {
    /// The role authorized by an SSH certificate.
    ///
    /// Standard SSH uses two types: ``NIOSSHCertifiedPublicKey/CertificateType/user`` to identify a
    /// user and ``NIOSSHCertifiedPublicKey/CertificateType/host`` to identify a host. For
    /// extensibility, this type is `RawRepresentable` rather than an enumeration.
    public struct CertificateType: RawRepresentable, Sendable {
        public var rawValue: UInt32

        public init(rawValue: UInt32) {
            self.rawValue = rawValue
        }

        /// A certificate valid for identifying a user.
        public static let user = CertificateType(rawValue: 1)

        /// A certificate valid for identifying a host.
        public static let host = CertificateType(rawValue: 2)
    }
}

extension NIOSSHCertifiedPublicKey.CertificateType: Hashable {}

extension NIOSSHCertifiedPublicKey.CertificateType: CustomStringConvertible {
    public var description: String {
        switch self {
        case .user:
            return "NIOSSHCertifiedPublicKey.CertificateType.user"
        case .host:
            return "NIOSSHCertifiedPublicKey.CertificateType.host"
        default:
            return "NIOSSHCertifiedPublicKey.CertificateType(rawValue: \(self.rawValue))"
        }
    }
}

extension NIOSSHCertifiedPublicKey {
    /// Heap-allocated copy-on-write storage for a certified public key.
    ///
    /// Backing `NIOSSHCertifiedPublicKey` with a class avoids copying a 153-byte value with 8
    /// reference-counted fields on every pass and provides the heap indirection required because
    /// `NIOSSHCertifiedPublicKey` both backs and contains `NIOSSHPublicKey` values. Because
    /// certified keys are long-lived, already allocate storage for their collections, and are
    /// rarely mutated outside uniquely owned certificate construction, placing indirection here
    /// keeps allocation and copy-on-write overhead low.
    fileprivate final class Backing {
        fileprivate var nonce: ByteBuffer
        fileprivate var serial: UInt64
        fileprivate var type: CertificateType
        fileprivate var key: NIOSSHPublicKey {
            willSet {
                if case .certified = newValue.backingKey {
                    preconditionFailure("Certificate may not use certified key as public key")
                }
            }
        }

        fileprivate var keyID: String
        fileprivate var validPrincipals: [String]
        fileprivate var validAfter: UInt64
        fileprivate var validBefore: UInt64
        fileprivate var criticalOptions: [String: String]
        fileprivate var extensions: [String: String]
        fileprivate var signatureKey: NIOSSHPublicKey {
            willSet {
                if case .certified = newValue.backingKey {
                    preconditionFailure("Certificate may not be signed by certified key")
                }
            }
        }

        fileprivate var signature: NIOSSHSignature

        fileprivate init(
            nonce: ByteBuffer,
            serial: UInt64,
            type: CertificateType,
            key: NIOSSHPublicKey,
            keyID: String,
            validPrincipals: [String],
            validAfter: UInt64,
            validBefore: UInt64,
            criticalOptions: [String: String],
            extensions: [String: String],
            signatureKey: NIOSSHPublicKey,
            signature: NIOSSHSignature
        ) throws {
            // These two contrains are _very important_: without them, a number of NIOSSHPublicKey operations become infinitely
            // recursive.
            if case .certified = key.backingKey {
                throw NIOSSHError.invalidCertificate(diagnostics: "Certificate may not use certified key as public key")
            }
            if case .certified = signatureKey.backingKey {
                throw NIOSSHError.invalidCertificate(diagnostics: "Certificate may not be signed by certified key")
            }

            self.nonce = nonce
            self.serial = serial
            self.type = type
            self.key = key
            self.keyID = keyID
            self.validPrincipals = validPrincipals
            self.validAfter = validAfter
            self.validBefore = validBefore
            self.criticalOptions = criticalOptions
            self.extensions = extensions
            self.signatureKey = signatureKey
            self.signature = signature
        }

        fileprivate init(copying original: Backing) {
            self.nonce = original.nonce
            self.serial = original.serial
            self.type = original.type
            self.key = original.key
            self.keyID = original.keyID
            self.validPrincipals = original.validPrincipals
            self.validAfter = original.validAfter
            self.validBefore = original.validBefore
            self.criticalOptions = original.criticalOptions
            self.extensions = original.extensions
            self.signatureKey = original.signatureKey
            self.signature = original.signature
        }
    }

    /// Guarantees that the storage for this key is unique. Must be called before mutating anything on `.backing`.
    mutating func ensureUniqueStorage() {
        if !isKnownUniquelyReferenced(&self.backing) {
            self.backing = Backing(copying: self.backing)
        }
    }
}

extension NIOSSHCertifiedPublicKey.Backing: Hashable {
    static func == (lhs: NIOSSHCertifiedPublicKey.Backing, rhs: NIOSSHCertifiedPublicKey.Backing) -> Bool {
        (lhs.nonce == rhs.nonce && lhs.serial == rhs.serial && lhs.type == rhs.type && lhs.key == rhs.key
            && lhs.keyID == rhs.keyID && lhs.validPrincipals == rhs.validPrincipals && lhs.validAfter == rhs.validAfter
            && lhs.validBefore == rhs.validBefore && lhs.criticalOptions == rhs.criticalOptions
            && lhs.extensions == rhs.extensions && lhs.signatureKey == rhs.signatureKey
            && lhs.signature == rhs.signature)
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(self.nonce)
        hasher.combine(self.serial)
        hasher.combine(self.type)
        hasher.combine(self.key)
        hasher.combine(self.keyID)
        hasher.combine(self.validPrincipals)
        hasher.combine(self.validAfter)
        hasher.combine(self.validBefore)
        hasher.combine(self.criticalOptions)
        hasher.combine(self.extensions)
        hasher.combine(self.signatureKey)
        hasher.combine(self.signature)
    }
}

extension ByteBuffer {
    @discardableResult
    mutating func writeCertifiedKey(_ key: NIOSSHCertifiedPublicKey) -> Int {
        // A certified key is the signable bytes plus the signature.
        var written = 0
        written += self.writeSignableBytes(key)
        written += self.writeCompositeSSHString { buffer in
            buffer.writeSSHSignature(key.signature)
        }
        return written
    }

    @discardableResult
    fileprivate mutating func writeSignableBytes(_ key: NIOSSHCertifiedPublicKey) -> Int {
        var written = 0
        var nonceCopy = key.nonce
        written += self.writeSSHString(key.keyPrefix)
        written += self.writeSSHString(&nonceCopy)
        written += self.writePublicKeyWithoutPrefix(key.key)
        written += self.writeInteger(key.serial)
        written += self.writeInteger(key.type.rawValue)
        written += self.writeSSHString(key.keyID.utf8)
        written += self.writePrincipals(key.validPrincipals)
        written += self.writeInteger(key.validAfter)
        written += self.writeInteger(key.validBefore)
        written += self.writeMapStringString(key.criticalOptions)
        written += self.writeMapStringString(key.extensions)
        written += self.writeSSHString([])  // reserved
        written += self.writeCompositeSSHString { buffer in
            buffer.writeSSHHostKey(key.signatureKey)
        }
        return written
    }

    mutating func readCertifiedKey() throws -> NIOSSHCertifiedPublicKey? {
        try self.rewindOnNilOrError { `self` in
            guard let keyPrefix = self.readSSHStringAsString() else {
                return nil
            }

            return try self.readCertifiedKeyWithoutKeyPrefix(keyPrefix.utf8)
        }
    }

    mutating func readCertifiedKeyWithoutKeyPrefix<Bytes: Collection>(
        _ keyPrefix: Bytes
    ) throws -> NIOSSHCertifiedPublicKey? where Bytes.Element == UInt8 {
        try self.rewindOnNilOrError { `self` in
            let innerKeyPrefix = try NIOSSHCertifiedPublicKey.baseKeyPrefixForKeyPrefix(keyPrefix)

            guard
                let nonce = self.readSSHString(),
                let key = try self.readPublicKeyWithoutPrefixForIdentifier(innerKeyPrefix),
                let serial = self.readInteger(as: UInt64.self),
                let rawType = self.readInteger(as: UInt32.self),
                let keyID = self.readSSHStringAsString(),
                var rawPrincipals = self.readSSHString(),
                let validAfter = self.readInteger(as: UInt64.self),
                let validBefore = self.readInteger(as: UInt64.self),
                var rawCriticalOptions = self.readSSHString(),
                var rawExtensions = self.readSSHString(),
                let _ = self.readSSHString(),  // reserved
                var rawSignatureKey = self.readSSHString(),
                var rawSignature = self.readSSHString()
            else {
                return nil
            }

            guard
                let principals = rawPrincipals.readPrincipals(),
                let criticalOptions = try rawCriticalOptions.readMapStringToString(),
                let extensions = try rawExtensions.readMapStringToString(),
                let signatureKey = try rawSignatureKey.readSSHHostKey(),
                let signature = try rawSignature.readSSHSignature()
            else {
                throw NIOSSHError.invalidSSHMessage(reason: "invalid encoding of certified key")
            }

            return try NIOSSHCertifiedPublicKey(
                nonce: nonce,
                serial: serial,
                type: NIOSSHCertifiedPublicKey.CertificateType(rawValue: rawType),
                key: key,
                keyID: keyID,
                validPrincipals: principals,
                validAfter: validAfter,
                validBefore: validBefore,
                criticalOptions: criticalOptions,
                extensions: extensions,
                signatureKey: signatureKey,
                signature: signature
            )
        }
    }

    @discardableResult
    private mutating func writePrincipals(_ principals: [String]) -> Int {
        self.writeCompositeSSHString { buffer in
            var written = 0
            for principal in principals {
                written += buffer.writeSSHString(principal.utf8)
            }
            return written
        }
    }

    @discardableResult
    private mutating func writeMapStringString(_ map: [String: String]) -> Int {
        self.writeCompositeSSHString { buffer in
            var written = 0

            // Weird note: for these structures, the map needs to be lexicographically ordered by key. For
            // that reason we actually manifest this into an array and sort: it's cheaper than all the hashing.
            let namesAndValues = Array(map).sorted(by: { $0.key < $1.key })
            for entry in namesAndValues {
                written += buffer.writeSSHString(entry.key.utf8)

                if entry.value.utf8.count > 0 {
                    written += buffer.writeCompositeSSHString { $0.writeSSHString(entry.value.utf8) }
                } else {
                    written += buffer.writeInteger(UInt32(0))  // Empty SSH string
                }
            }
            return written
        }
    }

    private mutating func readPrincipals() -> [String]? {
        var principals = [String]()
        principals.reserveCapacity(1)

        while self.readableBytes > 0 {
            guard let nextPrincipal = self.readSSHStringAsString() else {
                return nil
            }
            principals.append(nextPrincipal)
        }

        return principals
    }

    private mutating func readMapStringToString() throws -> [String: String]? {
        var map: [String: String] = [:]

        while self.readableBytes > 0 {
            guard let key = self.readSSHStringAsString(), var valueString = self.readSSHString() else {
                return nil
            }
            // There's a weirdness here: if the value is non-empty, it's got a string _inside_ it. If it's
            // empty, it doesn't.
            let value: String
            if valueString.readableBytes > 0 {
                guard let innerString = valueString.readSSHStringAsString() else {
                    throw NIOSSHError.invalidSSHMessage(reason: "Invalid encoding of certificate map")
                }
                value = innerString
            } else {
                value = ""
            }
            map[key] = value
        }

        return map
    }
}

extension DispatchWallTime {
    init(secondsSinceEpoch: UInt64) {
        let t = timespec(tv_sec: time_t(secondsSinceEpoch), tv_nsec: 0)
        self = DispatchWallTime(timespec: t)
    }
}
