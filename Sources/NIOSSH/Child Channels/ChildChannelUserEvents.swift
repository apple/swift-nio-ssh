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

/// A namespace for SSH channel request events.
public enum SSHChannelRequestEvent: Sendable {
    /// A request for the peer to allocate a pseudo-terminal.
    public struct PseudoTerminalRequest: Hashable, Sendable {
        /// A Boolean value that indicates whether the sender wants a reply to this PTY request.
        public var wantReply: Bool

        /// The value of the `TERM` environment variable, such as “vt100”.
        public var term: String

        /// The desired terminal width in characters.
        ///
        /// Overrides ``terminalPixelWidth`` when nonzero.
        public var terminalCharacterWidth: Int {
            Int(self._terminalCharacterWidth)
        }

        /// The desired terminal height in rows.
        ///
        /// Overrides ``terminalPixelHeight`` when nonzero.
        public var terminalRowHeight: Int {
            Int(self._terminalRowHeight)
        }

        /// The desired terminal width in pixels.
        ///
        /// ``terminalCharacterWidth`` overrides this value when nonzero.
        public var terminalPixelWidth: Int {
            Int(self._terminalPixelWidth)
        }

        /// The desired terminal height in pixels.
        ///
        /// ``terminalRowHeight`` overrides this value when nonzero.
        public var terminalPixelHeight: Int {
            Int(self._terminalPixelHeight)
        }

        /// The POSIX terminal modes.
        public var terminalModes: SSHTerminalModes

        fileprivate var _terminalCharacterWidth: UInt32

        fileprivate var _terminalRowHeight: UInt32

        fileprivate var _terminalPixelWidth: UInt32

        fileprivate var _terminalPixelHeight: UInt32

        public init(
            wantReply: Bool,
            term: String,
            terminalCharacterWidth: Int,
            terminalRowHeight: Int,
            terminalPixelWidth: Int,
            terminalPixelHeight: Int,
            terminalModes: SSHTerminalModes
        ) {
            self = .init(
                wantReply: wantReply,
                term: term,
                terminalCharacterWidth: UInt32(terminalCharacterWidth),
                terminalRowHeight: UInt32(terminalRowHeight),
                terminalPixelWidth: UInt32(terminalPixelWidth),
                terminalPixelHeight: UInt32(terminalPixelHeight),
                terminalModes: terminalModes
            )
        }

        internal init(
            wantReply: Bool,
            term: String,
            terminalCharacterWidth: UInt32,
            terminalRowHeight: UInt32,
            terminalPixelWidth: UInt32,
            terminalPixelHeight: UInt32,
            terminalModes: SSHTerminalModes
        ) {
            self.wantReply = wantReply
            self.term = term
            self._terminalCharacterWidth = terminalCharacterWidth
            self._terminalRowHeight = terminalRowHeight
            self._terminalPixelWidth = terminalPixelWidth
            self._terminalPixelHeight = terminalPixelHeight
            self.terminalModes = terminalModes
        }
    }

    /// A request that communicates a single environment variable for the peer to set.
    public struct EnvironmentRequest: Hashable, Sendable {
        /// The name of the environment variable.
        public var name: String

        /// The value of the environment variable.
        public var value: String

        /// A Boolean value that indicates whether the sender wants a reply to this request.
        public var wantReply: Bool

        public init(wantReply: Bool, name: String, value: String) {
            self.wantReply = wantReply
            self.name = name
            self.value = value
        }
    }

    /// A request for this session to invoke a shell.
    public struct ShellRequest: Hashable, Sendable {
        /// A Boolean value that indicates whether the sender wants a reply to this request.
        public var wantReply: Bool

        public init(wantReply: Bool) {
            self.wantReply = wantReply
        }
    }

    /// A request for this session to run a command.
    public struct ExecRequest: Hashable, Sendable {
        /// The command to run.
        public var command: String

        /// A Boolean value that indicates whether the sender wants a reply to this request.
        public var wantReply: Bool

        public init(command: String, wantReply: Bool) {
            self.command = command
            self.wantReply = wantReply
        }
    }

    /// An event indicating that the remote command exited with a status code.
    public struct ExitStatus: Hashable, Sendable {
        /// A Boolean value that indicates whether the sender wants a reply to this request.
        public var wantReply: Bool {
            false
        }

        /// The exit status code.
        public var exitStatus: Int {
            get {
                Int(self._exitStatus)
            }
            set {
                self._exitStatus = UInt32(newValue)
            }
        }

        private var _exitStatus: UInt32

        public init(exitStatus: Int) {
            self._exitStatus = UInt32(exitStatus)
        }

        fileprivate init(exitStatus: UInt32) {
            self._exitStatus = exitStatus
        }
    }

    /// An event indicating that a signal terminated the remote command.
    public struct ExitSignal: Hashable, Sendable {
        /// A Boolean value that indicates whether the sender wants a reply to this request.
        public var wantReply: Bool {
            false
        }

        /// The signal name without the “SIG” prefix, for example “USR1”.
        public var signalName: String

        /// The error message associated with the signal.
        public var errorMessage: String

        /// The language tag.
        public var language: String

        /// A Boolean value that indicates whether the command dumped a core file.
        public var dumpedCore: Bool

        public init(signalName: String, errorMessage: String, language: String, dumpedCore: Bool) {
            self.signalName = signalName
            self.errorMessage = errorMessage
            self.language = language
            self.dumpedCore = dumpedCore
        }
    }

    /// A request for this session to invoke a specific subsystem.
    public struct SubsystemRequest: Hashable, Sendable {
        /// A Boolean value that indicates whether the sender wants a reply to this request.
        public var wantReply: Bool

        /// The name of the subsystem to invoke.
        public var subsystem: String

        public init(subsystem: String, wantReply: Bool) {
            self.subsystem = subsystem
            self.wantReply = wantReply
        }
    }

    /// A notification that the terminal window size changed.
    ///
    /// Applies only when a pseudo-terminal is allocated.
    public struct WindowChangeRequest: Hashable, Sendable {
        /// A Boolean value that indicates whether the sender wants a reply to this window change request.
        public var wantReply: Bool {
            false
        }

        /// The desired terminal width in characters.
        ///
        /// Overrides ``terminalPixelWidth`` when nonzero.
        public var terminalCharacterWidth: Int {
            Int(self._terminalCharacterWidth)
        }

        /// The desired terminal height in rows.
        ///
        /// Overrides ``terminalPixelHeight`` when nonzero.
        public var terminalRowHeight: Int {
            Int(self._terminalRowHeight)
        }

        /// The desired terminal width in pixels.
        ///
        /// ``terminalCharacterWidth`` overrides this value when nonzero.
        public var terminalPixelWidth: Int {
            Int(self._terminalPixelWidth)
        }

        /// The desired terminal height in pixels.
        ///
        /// ``terminalRowHeight`` overrides this value when nonzero.
        public var terminalPixelHeight: Int {
            Int(self._terminalPixelHeight)
        }

        fileprivate var _terminalCharacterWidth: UInt32

        fileprivate var _terminalRowHeight: UInt32

        fileprivate var _terminalPixelWidth: UInt32

        fileprivate var _terminalPixelHeight: UInt32

        public init(
            terminalCharacterWidth: Int,
            terminalRowHeight: Int,
            terminalPixelWidth: Int,
            terminalPixelHeight: Int
        ) {
            self = .init(
                terminalCharacterWidth: UInt32(terminalCharacterWidth),
                terminalRowHeight: UInt32(terminalRowHeight),
                terminalPixelWidth: UInt32(terminalPixelWidth),
                terminalPixelHeight: UInt32(terminalPixelHeight)
            )
        }

        internal init(
            terminalCharacterWidth: UInt32,
            terminalRowHeight: UInt32,
            terminalPixelWidth: UInt32,
            terminalPixelHeight: UInt32
        ) {
            self._terminalCharacterWidth = terminalCharacterWidth
            self._terminalRowHeight = terminalRowHeight
            self._terminalPixelWidth = terminalPixelWidth
            self._terminalPixelHeight = terminalPixelHeight
        }
    }

    /// A request allowing the client to manage local flow control.
    ///
    /// The server sends this request. When ``clientCanDo`` is `true`, the client can perform flow
    /// control with Control-S and Control-Q.
    public struct LocalFlowControlRequest: Hashable, Sendable {
        /// A Boolean value that indicates whether the sender wants a reply to this request.
        public var wantReply: Bool {
            false
        }

        /// A Boolean value that indicates whether the client can use local flow control.
        public var clientCanDo: Bool

        public init(clientCanDo: Bool) {
            self.clientCanDo = clientCanDo
        }
    }

    /// A request that delivers a signal to the remote process.
    public struct SignalRequest: Hashable, Sendable {
        /// A Boolean value that indicates whether the sender wants a reply to this request.
        public var wantReply: Bool {
            false
        }

        /// The signal name without the “SIG” prefix, for example “USR1”.
        public var signal: String

        public init(signal: String) {
            self.signal = signal
        }
    }
}

extension SSHChannelRequestEvent {
    /// Constructs a channel request event from an SSH channel request message.
    ///
    /// Used before firing the event into the channel pipeline.
    internal static func fromMessage(_ message: SSHMessage.ChannelRequestMessage) -> (any Sendable)? {
        switch message.type {
        case .env(let name, let value):
            return EnvironmentRequest(wantReply: message.wantReply, name: name, value: value)
        case .exec(let command):
            return ExecRequest(command: command, wantReply: message.wantReply)
        case .exitStatus(let code):
            return ExitStatus(exitStatus: code)
        case .exitSignal(let name, let dumpedCore, let errorMessage, let language):
            return ExitSignal(signalName: name, errorMessage: errorMessage, language: language, dumpedCore: dumpedCore)
        case .ptyReq(let ptyReq):
            return PseudoTerminalRequest(
                wantReply: message.wantReply,
                term: ptyReq.termVariable,
                terminalCharacterWidth: ptyReq.characterWidth,
                terminalRowHeight: ptyReq.rowHeight,
                terminalPixelWidth: ptyReq.pixelWidth,
                terminalPixelHeight: ptyReq.pixelHeight,
                terminalModes: ptyReq.terminalModes
            )
        case .shell:
            return ShellRequest(wantReply: message.wantReply)
        case .subsystem(let subsystem):
            return SubsystemRequest(subsystem: subsystem, wantReply: message.wantReply)
        case .windowChange(let windowChange):
            return WindowChangeRequest(
                terminalCharacterWidth: windowChange.characterWidth,
                terminalRowHeight: windowChange.rowHeight,
                terminalPixelWidth: windowChange.pixelWidth,
                terminalPixelHeight: windowChange.pixelHeight
            )
        case .xonXoff(let clientCanDo):
            return LocalFlowControlRequest(clientCanDo: clientCanDo)
        case .signal(let signalName):
            return SignalRequest(signal: signalName)
        case .unknown:
            return nil
        }
    }
}

/// An event indicating that a channel success reply arrived for a channel request.
public struct ChannelSuccessEvent: Hashable, Sendable {
    public init() {}
}

/// An event indicating that a channel failure reply arrived for a channel request.
public struct ChannelFailureEvent: Hashable, Sendable {
    public init() {}
}

// MARK: Convert to messages

extension SSHMessage {
    init(_ event: SSHChannelRequestEvent.ShellRequest, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .shell,
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }

    init(_ event: SSHChannelRequestEvent.PseudoTerminalRequest, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .ptyReq(
                .init(
                    termVariable: event.term,
                    characterWidth: event._terminalCharacterWidth,
                    rowHeight: event._terminalRowHeight,
                    pixelWidth: event._terminalPixelWidth,
                    pixelHeight: event._terminalPixelHeight,
                    terminalModes: event.terminalModes
                )
            ),
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }

    init(_ event: SSHChannelRequestEvent.ExecRequest, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .exec(event.command),
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }

    init(_ event: SSHChannelRequestEvent.EnvironmentRequest, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .env(event.name, event.value),
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }

    init(_ event: SSHChannelRequestEvent.ExitStatus, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .exitStatus(UInt32(event.exitStatus)),
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }

    init(_ event: SSHChannelRequestEvent.ExitSignal, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .exitSignal(event.signalName, event.dumpedCore, event.errorMessage, event.language),
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }

    init(_ event: SSHChannelRequestEvent.SubsystemRequest, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .subsystem(event.subsystem),
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }

    init(_ event: SSHChannelRequestEvent.WindowChangeRequest, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .windowChange(
                .init(
                    characterWidth: event._terminalCharacterWidth,
                    rowHeight: event._terminalRowHeight,
                    pixelWidth: event._terminalPixelWidth,
                    pixelHeight: event._terminalPixelHeight
                )
            ),
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }

    init(_ event: SSHChannelRequestEvent.LocalFlowControlRequest, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .xonXoff(event.clientCanDo),
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }

    init(_ event: SSHChannelRequestEvent.SignalRequest, recipientChannel: UInt32) {
        let message = SSHMessage.ChannelRequestMessage(
            recipientChannel: recipientChannel,
            type: .signal(event.signal),
            wantReply: event.wantReply
        )
        self = .channelRequest(message)
    }
}
