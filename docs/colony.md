# Starting or joining a colony

A colony is an ordinary White Noise group of node runners and their sentries. People talk there;
sentries whistle there.

## 1. Vouch for your sentry

Your sentry only counts for others once you vouch for it from your main Nostr key, in a NIP-51
follow set with the `d` tag `burrowguard` (kind 30000). With [nak](https://github.com/fiatjaf/nak),
signing with your own key on your own machine (never on the node):

```sh
nak event -k 30000 -t d=burrowguard -t p=<your sentry's hex pubkey> -t title="burrowguard sentries" \
  --sec <your nsec or bunker> wss://relay.damus.io wss://nos.lol wss://relay.primal.net
```

List every sentry you run in one event (`-t p=...` once per sentry). To revoke one, publish the list
again without it. Others refresh hourly and never go back to an older list.

`burrowguard status` prints the sentry's npub; `nak decode <npub>` gives its hex.

## 2. Follow the people you trust

Burrowguard trusts the sentries of people your main key follows (kind 3), and only through their
vouch list. You do not need to follow anyone's sentry.

To trust a runner without following them, send `peer <their npub>` in the owner chat (`unpeer` undoes
it), or add them under "Peers you added" on the dashboard.

## 3. Make or join the group

In White Noise, create a group (or be added to one) with the runners you trust, and add your
sentry's npub. With the `wn-agent` backend, your sentry accepts invites only from you and from
`colony.inviters`, so if a friend runs the group, either make yourself admin to add your sentry, or
put their npub in `colony.inviters` and run `sudo burrowguard wot` once. On the `wn` backend there
is no invite allowlist, so anyone can add the sentry to a group, and a group is only a colony after
you run `join` or list it in `transport.colony_groups`.

Then, in the owner chat with your sentry:

```
groups          lists the groups it has seen messages from
join 3fa2       makes the group with that id prefix a colony
```

## 4. Check

`whistle-test` (as root on the node) sends a test whistle. Other sentries log it, and an
unvouched sentry shows up in their `colony` summary as unvouched.

## What a colony member can and cannot do to your node

- They can make your sentry tell you about attacks on services you run.
- With at least `peer_block_quorum` distinct people, on at least two different sentries, agreeing
  within 6 h at medium severity or above, they can make your firewall
  refuse new inbound connections from a public IP for up to 7 days. Never your peers, your private
  networks or your `never_block` ranges, and never outbound traffic.
- They cannot make your sentry run anything, reveal anything, change its settings, or trip it.
