# @ogmara/sdk

TypeScript/JavaScript SDK for [Ogmara](https://ogmara.org), the decentralized
chat and news platform on the [Klever](https://klever.org) blockchain.

- Read and write channels, news and direct messages through any Ogmara node
- Live updates over WebSocket, with automatic reconnect
- Klever wallet signing, on-chain device links and end-to-end encryption
- Full type definitions, no framework and no native dependencies

## Install

```bash
npm install @ogmara/sdk
```

Works in browsers, React Native and Node.js (^20.19.0 or >=22.12.0).

## Quick start

Reading public data needs no account:

```ts
import { OgmaraClient } from '@ogmara/sdk';

const client = new OgmaraClient({
  nodeUrl: 'https://your-node.example.com',
  expectedNetwork: 'mainnet', // or 'testnet'
});

const { channels } = await client.listChannels();
for (const ch of channels) console.log(ch.channel_id, ch.slug);

const { messages } = await client.getChannelMessages(1, { limit: 20 });
```

Before it signs a login, the client checks in the on-chain registry that the node is the one it claims to be. If you
reach a registered node under a host name its operator did not publish, set `expectedNodeId` to its ID.

To write, attach a wallet:

```ts
import { WalletSigner } from '@ogmara/sdk';

// Never put a private key into your source code.
client.withSigner(await WalletSigner.fromHex(process.env.OGMARA_KEY!));

await client.sendMessage(1, 'Hello Ogmara!');
await client.postNews('My first post', 'Hello world', { tags: ['ogmara'] });
```

A new wallet solves a small proof of work before its first write. The SDK does
this for you.

## Live updates

```ts
import { subscribe } from '@ogmara/sdk';

const sub = subscribe({
  nodeUrl: 'https://your-node.example.com',
  channels: ['1'],
  onEvent: (event) => {
    if (event.type === 'message') console.log(event.envelope);
  },
});

sub.subscribe(['2']); // add a channel
sub.close();          // stop
```

## Learn more

- [API reference](https://ogmara.org/developers.html): REST, WebSocket, signing, smart contract and all SDK modules
- [SDK tutorial](https://ogmara.org/tutorials/developer-sdk.html)
- [Build a bot](https://ogmara.org/tutorials/build-a-bot.html)
- [Channel keys](https://github.com/Ogmara/sdk-js/blob/main/docs/channel-keys.md): only for full clients with encrypted channels
- [Changelog](https://github.com/Ogmara/sdk-js/blob/main/CHANGELOG.md)
- [Building the SDK from source](https://github.com/Ogmara/sdk-js/blob/main/BUILDING.md)

## License

MIT
