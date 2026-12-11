# Changelog

## Unreleased

- `[routes]`: a relay in front of a hosting panel. It keeps the panel's route table (long
  polling with a bearer token) and forwards players of its names straight to the servers'
  addresses, holds logins while a server starts or moves (`hold-seconds`), answers pings and
  logins of stopped, suspended and unknown names with a message, reports its numbers to the
  panel, and can send the player's address in a PROXY v2 header (`proxy-protocol`).
- `capacity.mode = "auto"` sees the limits of the relay's own cgroup (a systemd unit's
  `MemoryMax` and `CPUQuota`), not only those of a container: memory and CPU use are measured
  against them.
- Generated names: every server gets a readable name such as `brave-otter-2741`, made from
  curated lists of harmless words, the first time it comes online; it stays with its key.
- `names.custom = false` turns own names off: servers that ask for one are told clearly that
  this relay gives generated names only (refusal code 11).
- Word lists against offensive, hateful, sexual and impersonating own names: built-in lists
  (`en`, `de`, `impersonation`) and the operator's own files (`names.lists-dir`), compared after
  leetspeak, repeated letters and dashes are normalised.
- An optional external name check (`[names.check]`): Jev (TypeSafe AI), any HTTP service or a
  program, with a timeout, a cache and a choice between failing open and failing closed.
- Admin commands `revoke <name>` (withdraw a name) and `rename <name> <new>`.
- An optional web dashboard (`[dashboard]`, off by default): live statistics of tunnels,
  players, bandwidth, connections and refusals, capacity, every tunnel and the relays of a
  cluster, with kick, ban, rename and withdraw. Password login, no external assets.
- Clusters of several relays (`[cluster]`): one relay is the name registry, so names are unique
  and the same on every relay; relays pass players on to the relay a tunnel is online on, and
  report their load to servers choosing a relay (probes).
- An optional authoritative DNS responder (`[dns]`), so `<name>.<domain>` leads to the relay the
  tunnel is online on, also after a server moved to another relay.
- Refusal code 12: the relay cannot take the tunnel right now (name registry or name check
  unreachable); servers try another relay or again later.
- Metrics: probes, forwarded connections and the load servers see.
