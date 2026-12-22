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

/// A delegate that an SSH server uses to handle SSH global requests.
///
/// Global requests manage connection-wide SSH resources. Currently, ``GlobalRequestDelegate``
/// supports TCP port forwarding requests, letting a client ask the server to listen on a port on
/// its behalf.
///
/// All methods on this protocol have default implementations that reject requests.
public protocol GlobalRequestDelegate {
    /// Handles a client request to manage TCP port forwarding.
    ///
    /// The `EventLoop` for `promise` must match the event loop that created `handler`.
    ///
    /// The default implementation rejects all requests to establish TCP port forwarding.
    func tcpForwardingRequest(
        _: GlobalRequest.TCPForwardingRequest,
        handler: NIOSSHHandler,
        promise: EventLoopPromise<GlobalRequest.TCPForwardingResponse>
    )
}

extension GlobalRequestDelegate {
    public func tcpForwardingRequest(
        _ request: GlobalRequest.TCPForwardingRequest,
        handler: NIOSSHHandler,
        promise: EventLoopPromise<GlobalRequest.TCPForwardingResponse>
    ) {
        // The default implementation rejects all requests.
        promise.fail(NIOSSHError.unsupportedGlobalRequest)
    }
}

/// A namespace for SSH global request and response types.
///
/// Contains the request and response types that ``GlobalRequestDelegate`` implementations handle.
public enum GlobalRequest: Sendable {
    /// A client request asking the server to start or stop listening on a port on the client's behalf.
    ///
    /// When accepted, the server listens on the requested port and forwards accepted connections to
    /// the client using the “forwarded-tcpip” channel type.
    public enum TCPForwardingRequest: Equatable, Sendable {
        /// A request to listen on the specified address.
        case listen(host: String, port: Int)

        /// A request to stop listening on the specified address.
        case cancel(host: String, port: Int)
    }

    /// The data returned in a successful response to a TCP forwarding request.
    public struct TCPForwardingResponse: Hashable, Sendable {
        /// The port that the server bound when the client requested port `0`, or `nil` otherwise.
        public var boundPort: Int?

        public init(boundPort: Int?) {
            self.boundPort = boundPort
        }
    }

    enum GlobalRequestResponse: Equatable {
        case tcpForwarding(TCPForwardingResponse)
        case unknown(ByteBuffer)
    }
}

/// The internal default global request delegate, which rejects all requests.
internal struct DefaultGlobalRequestDelegate: GlobalRequestDelegate {}

extension SSHMessage.GlobalRequestMessage.RequestType {
    internal init(_ request: GlobalRequest.TCPForwardingRequest) {
        switch request {
        case .listen(let host, let port):
            self = .tcpipForward(host, UInt32(port))
        case .cancel(let host, let port):
            self = .cancelTcpipForward(host, UInt32(port))
        }
    }
}

extension GlobalRequest.TCPForwardingResponse {
    internal init(_ response: SSHMessage.RequestSuccessMessage) {
        var data = response.buffer
        if let boundPort = data.readInteger(as: UInt32.self) {
            self.boundPort = Int(boundPort)
        }
    }
}

extension SSHMessage.RequestSuccessMessage {
    internal init(_ request: GlobalRequest.GlobalRequestResponse, allocator: ByteBufferAllocator) {
        switch request {
        case .tcpForwarding(let response):
            var buffer = allocator.buffer(capacity: 4)
            if let port = response.boundPort {
                buffer.writeInteger(UInt32(port))
            }
            self.buffer = buffer
        case .unknown(let buffer):
            self.buffer = buffer
        }
    }
}
