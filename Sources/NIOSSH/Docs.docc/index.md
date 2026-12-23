# ``NIOSSH``

Build SSH clients and servers with SwiftNIO.

## Overview

### About SwiftNIO SSH

SwiftNIO SSH is a programmatic implementation of SSH: a collection of APIs for building SSH-speaking endpoints. Like `libssh2` rather than `openssh`, SwiftNIO SSH doesn't ship production-ready SSH clients or servers; instead, it provides the building blocks for creating them.

Programmatic SSH is useful for several reasons. First, SSH has a unique relationship to interactivity. Developers routinely use SSH to run commands on remote machines or open interactive shells. Responding to those requests programmatically opens up alternative modes of interaction --- for example, Twisted's Manhole uses [a programmatic SSH implementation called `conch`](https://twistedmatrix.com/trac/wiki/TwistedConch) to provide an interactive Python interpreter inside a running server, and [ssh-chat](https://github.com/shazow/ssh-chat) provides a chat room instead of a standard shell. TCP forwarding enables further custom workflows.

Second, services often need to run commands on remote services. While `Process` handles local commands and can launch an `ssh` client as a subprocess for remote commands, invoking SSH directly is often simpler. That's [`libssh2`](https://www.libssh2.org)'s target use case. SwiftNIO SSH provides the networking and cryptographic layer equivalent to `libssh2`, letting you drive SSH sessions directly from Swift services.

Recent versions of SwiftNIO SSH support Swift 6.1 and newer. The following table lists the minimum Swift version for each release:

SwiftNIO SSH        | Minimum Swift version
--------------------|----------------------
`0.0.0  ..< 0.3.0`  | 5.1
`0.3.0  ..< 0.4.0`  | 5.2
`0.4.0  ..< 0.5.0`  | 5.4
`0.5.0  ..< 0.6.2`  | 5.5.2
`0.6.2  ..< 0.9.0`  | 5.6
`0.9.0  ..< 0.9.2`  | 5.8
`0.9.2  ..< 0.10.0` | 5.9
`0.10.0 ..< 0.12.0` | 5.10
`0.12.0 ..< 0.13.0` | 6.0
`0.13.0 ...`        | 6.1

### Supported features

SwiftNIO SSH supports SSHv2 with the following features:

- All session channel features, including shell and exec channel requests
- Direct and reverse TCP port forwarding
- Modern cryptographic primitives only: Ed25519 and ECDSA over the major NIST curves (P256, P384, P521) for asymmetric cryptography, AES-GCM for symmetric cryptography, and X25519 for key exchange
- Password and public key user authentication
- All platforms that SwiftNIO and Swift Crypto support

### Use SwiftNIO SSH

SwiftNIO SSH provides a SwiftNIO `ChannelHandler`, ``NIOSSHHandler``, which implements the bulk of the SSH protocol. You don't generate SSH messages directly; instead, you interact with ``NIOSSHHandler`` through child channels and delegates.

SSH is a multiplexed protocol: each SSH connection splits into multiple bidirectional communication channels. SwiftNIO SSH models these with a “child channel” abstraction. When a peer creates an SSH channel, SwiftNIO SSH creates a NIO `Channel` to represent all traffic on that SSH channel. Within a child `Channel`, all events stay strictly ordered relative to one another; across different channels, the implementation can interleave events freely.

An active SSH connection looks like this:

```
┌ ─ NIO Channel ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ┐

│     ┌────────────────────────────────┐    │
      │                                │
│     │                                │    │
      │                                │
│     │                                │    │
      │         NIOSSHHandler          │───────────────────────┐
│     │                                │    │                  │
      │                                │                       │
│     │                                │    │                  │
      │                                │                       │
│     └────────────────────────────────┘    │                  │
                                                               │
└ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ┘                  │
                                                               │
                                                               │
                                                               │
                                                               │
                                                               ▼
                     ┌── SSH Child Channel ─────────────────────────────────────────────────────────────┐
                     │                                                                                  │
                     │   ┌────────────────────────────────┐      ┌────────────────────────────────┐     ├───┐
                     │   │                                │      │                                │     │   │
                     │   │                                │      │                                │     │   ├───┐
                     │   │                                │      │                                │     │   │   │
                     │   │                                │      │                                │     │   │   │
                     │   │          User Handler          │      │          User Handler          │     │   │   │
                     │   │                                │      │                                │     │   │   │
                     │   │                                │      │                                │     │   │   │
                     │   │                                │      │                                │     │   │   │
                     │   │                                │      │                                │     │   │   │
                     │   └────────────────────────────────┘      └────────────────────────────────┘     │   │   │
                     │                                                                                  │   │   │
                     └───┬──────────────────────────────────────────────────────────────────────────────┘   │   │
                         │                                                                                  │   │
                         └───┬──────────────────────────────────────────────────────────────────────────────┘   │
                             │                                                                                  │
                             └──────────────────────────────────────────────────────────────────────────────────┘
```

Each SSH channel has a channel type. `NIOSSH` supports three: `session`, `directTCPIP`, and `forwardedTCPIP`. The most common type is `session`, which represents running a named program or a shell. The other two types support TCP port forwarding.

An SSH channel operates on a single data type: ``SSHChannelData``. This structure models both regular and “extended” channel data. Regular channel data (``SSHChannelData/DataType/channel``) carries most traffic. In ``SSHChannelType/session`` channels, ``SSHChannelData/DataType/channel`` carries standard input and standard output, while ``SSHChannelData/DataType/stdErr`` carries standard error. In TCP forwarding channels, only ``SSHChannelData/DataType/channel`` is used, carrying the forwarded data.

#### Channel events

An ``SSHChannelType/session`` channel represents running a command. Inbound user events communicate how the channel operates:

- ``SSHChannelRequestEvent/PseudoTerminalRequest``: Requests allocation of a pseudo-terminal.
- ``SSHChannelRequestEvent/EnvironmentRequest``: Requests a single environment variable for the command, always sent before the command itself.
- ``SSHChannelRequestEvent/ShellRequest``: Requests that the server run the authenticated user's shell.
- ``SSHChannelRequestEvent/ExecRequest``: Requests that the server run a specific command.
- ``SSHChannelRequestEvent/ExitStatus``: Signals that the remote command exited and reports its exit code.
- ``SSHChannelRequestEvent/ExitSignal``: Indicates that a signal terminated the remote command and identifies which signal.
- ``SSHChannelRequestEvent/SignalRequest``: Sends a signal to the remote command.
- ``SSHChannelRequestEvent/LocalFlowControlRequest``: Indicates whether the client can perform Control-Q/Control-S flow control itself.
- ``SSHChannelRequestEvent/WindowChangeRequest``: Reports a change in the client's terminal window size to the allocated pseudo-terminal.
- ``SSHChannelRequestEvent/SubsystemRequest``: Requests a specific subsystem, whose meaning depends on your use case.

Port forwarding channels don't use these events. SSH implementations that support ``SSHChannelType/session`` channels need to handle most or all of them.

Each event also has a `wantReply` field that indicates whether the request needs a success or failure reply. When it does, send one of these two events:

- ``ChannelSuccessEvent`` to communicate success.
- ``ChannelFailureEvent`` to communicate failure.

#### Half-closure

The SSH protocol uses half-closure extensively on child channels. NIO `Channel` instances disable half-closure support by default, and SwiftNIO SSH preserves that default. However, leaving half-closure disabled causes SSH child channels to behave unexpectedly, so enable half-closure support on all child channels:

```swift
channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true)
```

With this option set, standard NIO half-closure applies. When the remote peer sends EOF, the channel fires the inbound user event `ChannelEvent.inputClosed`. To send EOF yourself, call `close(mode: .output)`.

#### User authentication

To manage user authentication, SwiftNIO SSH uses two delegate protocols: ``NIOSSHClientUserAuthenticationDelegate`` and ``NIOSSHServerUserAuthenticationDelegate``. Provide an implementation of the appropriate delegate for your client or server.

For clients, SwiftNIO SSH invokes ``NIOSSHClientUserAuthenticationDelegate/nextAuthenticationType(availableMethods:nextChallengePromise:)`` on your delegate. The `availableMethods` parameter is an ``NIOSSHAvailableUserAuthenticationMethods`` value listing the methods the server accepts. Complete `nextChallengePromise` with an authentication offer, or with `nil` when the client has no more methods to try.

For servers, your delegate provides a ``NIOSSHServerUserAuthenticationDelegate/supportedAuthenticationMethods`` property listing the methods it supports. Each time a client sends an authentication request, SwiftNIO SSH invokes ``NIOSSHServerUserAuthenticationDelegate/requestReceived(request:responsePromise:)``. Because clients can issue authentication requests concurrently, this method can run in parallel. Succeed `responsePromise` with ``NIOSSHUserAuthenticationOutcome/success``, ``NIOSSHUserAuthenticationOutcome/failure``, or ``NIOSSHUserAuthenticationOutcome/partialSuccess(remainingMethods:)`` to require further challenges.

#### Direct port forwarding

Direct port forwarding forwards connections from client to server. Typically, the client listens on a local port, forwards inbound connections to the server, and asks the server to open outbound connections to a target host and port.

Clients open direct forwarding channels with the ``SSHChannelType/directTCPIP(_:)`` channel type.

#### Remote port forwarding and global requests

In remote port forwarding, the client asks the server to listen on a specific address and port and forward inbound connections to the client. Clients request this behavior using global requests.

Initiate global requests with ``NIOSSHHandler/sendTCPForwardingRequest(_:promise:)`` and handle them with a ``GlobalRequestDelegate``. SwiftNIO SSH supports two global requests:

- ``GlobalRequest/TCPForwardingRequest/listen(host:port:)``: Asks the server to listen on the specified host and port.
- ``GlobalRequest/TCPForwardingRequest/cancel(host:port:)``: Cancels listening on the specified host and port.

Servers receive and respond to these requests by implementing ``GlobalRequestDelegate/tcpForwardingRequest(_:handler:promise:)-eq68``, passing the response to `promise`.

Servers then send forwarded channels to the client using the ``SSHChannelType/forwardedTCPIP(_:)`` channel type.

## Topics

### Connections

- ``NIOSSHHandler``
- ``SSHConnectionRole``
- ``SSHClientConfiguration``
- ``SSHServerConfiguration``
- ``NIOUserAuthBannerEvent``
- ``UserAuthSuccessEvent``

### Port forwarding

- ``GlobalRequestDelegate``
- ``GlobalRequest``

### User authentication

- ``NIOSSHClientUserAuthenticationDelegate``
- ``NIOSSHServerUserAuthenticationDelegate``
- ``SimplePasswordDelegate``
- ``DenyAllServerAuthDelegate``
- ``NIOSSHAvailableUserAuthenticationMethods``
- ``NIOSSHUserAuthenticationRequest``
- ``NIOSSHUserAuthenticationOffer``
- ``NIOSSHUserAuthenticationOutcome``

### Host key verification

- ``NIOSSHClientServerAuthenticationDelegate``

### Child channels

- ``SSHChannelType``
- ``SSHChannelData``
- ``SSHChildChannelOptions``
- ``SSHChannelRequestEvent``
- ``ChannelSuccessEvent``
- ``ChannelFailureEvent``
- ``SSHTerminalModes``

### Keys and signatures

- ``NIOSSHPublicKey``
- ``NIOSSHPrivateKey``
- ``NIOSSHCertifiedPublicKey``
- ``NIOSSHSignature``
- ``NIOSSHEncryptablePayload``

### Errors

- ``NIOSSHError``
