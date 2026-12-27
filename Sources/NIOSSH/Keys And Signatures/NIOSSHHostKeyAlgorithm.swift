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

/// An algorithm a server can use to identify itself to a client.
///
/// Clients choose which of these to offer with ``SSHClientConfiguration/hostKeyAlgorithms``.
public struct NIOSSHHostKeyAlgorithm: Hashable, Sendable {
    /// The name of this algorithm on the wire.
    internal let name: Substring

    /// An Ed25519 host key: `ssh-ed25519`.
    public static let ed25519 = Self(name: "ssh-ed25519")

    /// A P256 ECDSA host key: `ecdsa-sha2-nistp256`.
    public static let ecdsaP256 = Self(name: "ecdsa-sha2-nistp256")

    /// A P384 ECDSA host key: `ecdsa-sha2-nistp384`.
    public static let ecdsaP384 = Self(name: "ecdsa-sha2-nistp384")

    /// A P521 ECDSA host key: `ecdsa-sha2-nistp521`.
    public static let ecdsaP521 = Self(name: "ecdsa-sha2-nistp521")

    /// An OpenSSH certificate for an Ed25519 host key: `ssh-ed25519-cert-v01@openssh.com`.
    public static let certifiedEd25519 = Self(name: "ssh-ed25519-cert-v01@openssh.com")

    /// An OpenSSH certificate for a P256 ECDSA host key: `ecdsa-sha2-nistp256-cert-v01@openssh.com`.
    public static let certifiedECDSAP256 = Self(name: "ecdsa-sha2-nistp256-cert-v01@openssh.com")

    /// An OpenSSH certificate for a P384 ECDSA host key: `ecdsa-sha2-nistp384-cert-v01@openssh.com`.
    public static let certifiedECDSAP384 = Self(name: "ecdsa-sha2-nistp384-cert-v01@openssh.com")

    /// An OpenSSH certificate for a P521 ECDSA host key: `ecdsa-sha2-nistp521-cert-v01@openssh.com`.
    public static let certifiedECDSAP521 = Self(name: "ecdsa-sha2-nistp521-cert-v01@openssh.com")
}

extension NIOSSHHostKeyAlgorithm: CustomStringConvertible {
    public var description: String {
        String(self.name)
    }
}
