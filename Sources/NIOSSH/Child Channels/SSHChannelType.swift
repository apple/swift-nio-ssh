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

import NIOCore

/// The type of an SSH channel.
///
/// Every SSH channel has one of several types. The most common is ``SSHChannelType/session``,
/// which represents running a remote program, shell, or subsystem.
///
/// Other major types include X11 channels (not supported by `swift-nio-ssh`), direct TCP/IP (for
/// forwarding a connection from the SSH client to the SSH server), and forwarded TCP/IP (for
/// forwarding a connection accepted on a server listening socket on behalf of the client).
///
/// Retrieve metadata associated with a channel type using channel options.
public enum SSHChannelType: Equatable, Sendable {
    /// A session channel that runs a remote program, shell, or subsystem.
    case session

    /// A direct TCP/IP channel requesting that the server open an outbound connection.
    case directTCPIP(DirectTCPIP)

    /// A forwarded TCP/IP channel carrying a connection accepted on a listening socket to the client.
    case forwardedTCPIP(ForwardedTCPIP)
}

extension SSHChannelType {
    /// Metadata for a client request asking the server to open an outbound TCP connection.
    public struct DirectTCPIP: Equatable, Sendable {
        /// The target host for the forwarded TCP connection.
        public var targetHost: String

        /// The target port for the forwarded TCP connection.
        public var targetPort: Int {
            get {
                Int(self._targetPort)
            }
            set {
                self._targetPort = UInt16(newValue)
            }
        }

        /// The address of the initiating peer.
        public var originatorAddress: SocketAddress

        fileprivate private(set) var _targetPort: UInt16

        public init(targetHost: String, targetPort: Int, originatorAddress: SocketAddress) {
            self.targetHost = targetHost
            self._targetPort = UInt16(targetPort)
            self.originatorAddress = originatorAddress
        }

        internal init(targetHost: String, targetPort: UInt16, originatorAddress: SocketAddress) {
            self.targetHost = targetHost
            self._targetPort = targetPort
            self.originatorAddress = originatorAddress
        }
    }
}

extension SSHChannelType {
    /// Metadata for a connection accepted on a server listening socket and forwarded to the client.
    public struct ForwardedTCPIP: Equatable, Sendable {
        /// The host the remote peer connected to, matching the requested listening host.
        public var listeningHost: String

        /// The port on which the server listens and to which the remote peer connected.
        public var listeningPort: Int {
            get {
                Int(self._listeningPort)
            }
            set {
                self._listeningPort = UInt16(newValue)
            }
        }

        /// The address of the remote peer.
        public var originatorAddress: SocketAddress

        fileprivate private(set) var _listeningPort: UInt16

        public init(listeningHost: String, listeningPort: Int, originatorAddress: SocketAddress) {
            self.originatorAddress = originatorAddress
            self.listeningHost = listeningHost
            self._listeningPort = UInt16(listeningPort)
        }

        internal init(listeningHost: String, listeningPort: UInt16, originatorAddress: SocketAddress) {
            self.originatorAddress = originatorAddress
            self.listeningHost = listeningHost
            self._listeningPort = listeningPort
        }
    }
}

extension SSHChannelType {
    internal init(_ message: SSHMessage.ChannelOpenMessage) {
        switch message.type {
        case .session:
            self = .session
        case .directTCPIP(let message):
            self = .directTCPIP(
                .init(
                    targetHost: message.hostToConnectTo,
                    targetPort: message.portToConnectTo,
                    originatorAddress: message.originatorAddress
                )
            )
        case .forwardedTCPIP(let message):
            self = .forwardedTCPIP(
                .init(
                    listeningHost: message.hostListening,
                    listeningPort: message.portListening,
                    originatorAddress: message.originatorAddress
                )
            )
        }
    }
}

extension SSHMessage.ChannelOpenMessage.ChannelType {
    internal init(_ type: SSHChannelType) {
        switch type {
        case .session:
            self = .session
        case .directTCPIP(let data):
            self = .directTCPIP(
                .init(
                    hostToConnectTo: data.targetHost,
                    portToConnectTo: data._targetPort,
                    originatorAddress: data.originatorAddress
                )
            )
        case .forwardedTCPIP(let data):
            self = .forwardedTCPIP(
                .init(
                    hostListening: data.listeningHost,
                    portListening: data._listeningPort,
                    originatorAddress: data.originatorAddress
                )
            )
        }
    }
}
