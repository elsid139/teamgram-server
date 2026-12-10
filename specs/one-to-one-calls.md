# One-to-one calls

The community BFF can run the MTProto signaling for one-to-one calls. The two clients negotiate end-to-end encrypted media and generate their own call key. The service uses the existing user, privacy and update services to resolve the parties and deliver call state.

On a single BFF instance, add the following setting to its configuration:

```yaml
OneToOneCalls:
  AllowVideo: false
  TURNIP: "192.0.2.1"
  TURNPort: 3478
  TURNCredentialsFile: "/run/secrets/teamgram-turn"
```

In the session service, add these routes to `BFFProxyClients.IDMap` using the name of the configured BFF:

```yaml
"/mtproto.RPCVoipCalls": "bff.bff"
"/mtproto.RPCSecretChats/messages_getDhConfig": "bff.bff"
```

Set `AllowVideo: true` to allow video calls. The service keeps call state in memory. Restarting the BFF ends its in-progress calls, and this configuration requires a single BFF instance. Both users must be online to receive call updates.

Peer-to-peer media is available when both users' privacy rules and client protocols allow it. The iOS client requires at least one advertised connection endpoint even for peer-to-peer calls. Configure a TURN relay reachable by both clients. Mount a read-only secret file containing one `username:password` line for a dedicated TURN account. Restrict the relay and its peers to the network intended for calls.
