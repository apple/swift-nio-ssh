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

/// The data type passed through SSH child channels.
///
/// ``SSHChannelData`` is the baseline data type for `SSHChildChannel` instances. It represents
/// both `SSH_MSG_CHANNEL_DATA` and `SSH_MSG_CHANNEL_EXTENDED_DATA` in a single structure that
/// records the distinction through ``type``.
public struct SSHChannelData {
    /// The type of this data.
    public var type: DataType

    /// The data in this message.
    public var data: IOData

    public init(type: DataType, data: IOData) {
        self.type = type
        self.data = data
    }
}

extension SSHChannelData: Equatable {}

extension SSHChannelData: Sendable {}

extension SSHChannelData {
    /// The kind of data carried in an SSH channel data payload.
    ///
    /// Regular ``SSHChannelData/DataType/channel`` data carries standard channel traffic, while
    /// extended data types such as ``SSHChannelData/DataType/stdErr`` carry auxiliary streams.
    public struct DataType {
        internal var _baseType: UInt32

        /// Regular channel data.
        public static let channel = DataType(_baseType: 0)

        /// Extended data associated with standard error.
        public static let stdErr = DataType(_baseType: 1)

        /// Creates a channel data type for a custom extended data code.
        public init(extended: Int) {
            precondition(extended != 0)
            self._baseType = UInt32(extended)
        }

        private init(_baseType: UInt32) {
            self._baseType = _baseType
        }
    }
}

extension SSHChannelData.DataType: Hashable {}

extension SSHChannelData.DataType: Sendable {}

extension SSHChannelData.DataType: CustomStringConvertible {
    public var description: String {
        switch self {
        case .channel:
            return "SSHChannelData.channel"
        case .stdErr:
            return "SSHChannelData.stdErr"
        default:
            return "SSHChannelData(extended: \(self._baseType))"
        }
    }
}

extension SSHChannelData.DataType: ExpressibleByIntegerLiteral {
    public init(integerLiteral value: UInt32) {
        precondition(value != 0)
        self._baseType = value
    }
}

extension SSHChannelData {
    internal init(_ message: SSHMessage.ChannelDataMessage) {
        self = .init(type: .channel, data: .byteBuffer(message.data))
    }

    internal init(_ message: SSHMessage.ChannelExtendedDataMessage) {
        self = .init(type: .init(message.dataTypeCode), data: .byteBuffer(message.data))
    }
}

extension SSHChannelData.DataType {
    internal init(_ code: SSHMessage.ChannelExtendedDataMessage.Code) {
        switch code {
        case .stderr:
            self = .stdErr
        }
    }
}

extension SSHMessage {
    internal init(_ channelData: SSHChannelData, recipientChannel: UInt32) {
        guard case .byteBuffer(let bb) = channelData.data else {
            // TODO: Support fileregion!
            preconditionFailure("FileRegion not supported at this time")
        }

        switch channelData.type {
        case .channel:
            self = .channelData(.init(recipientChannel: recipientChannel, data: bb))
        case .stdErr:
            self = .channelExtendedData(.init(recipientChannel: recipientChannel, dataTypeCode: .stderr, data: bb))
        default:
            preconditionFailure("Non-stderr extended data codes are not supported")
        }
    }
}
