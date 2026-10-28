# psiphon-tunnel-core (Psiphon egresses)

Postern runs the egresses of kind `psiphon` on Psiphon's own client, the ConsoleClient of
[psiphon-tunnel-core](https://github.com/Psiphon-Labs/psiphon-tunnel-core), as a separate
program in a container of the node (`internal/providers/psiphoncore`). Postern does not link it
or include its code in its own programs: the agent writes a configuration file, starts the
binary, and uses the SOCKS5 port that the client opens on the loopback. Postern itself stays
under its own licence (AGPL-3.0).

## Licence

psiphon-tunnel-core is licensed under the **GNU General Public License v3.0** (GPL-3.0):
<https://github.com/Psiphon-Labs/psiphon-tunnel-core/blob/master/LICENSE>.

## The binary that Postern ships

Each release of Postern builds the client itself (Ruling S2-26) and ships it, signed by the
release key, as `psiphon-core-linux-amd64` and `psiphon-core-linux-arm64`
(`scripts/psiphon-core.sh`, run by `scripts/release.sh build`). Psiphon's own prebuilt binary
(`Psiphon-Labs/psiphon-tunnel-core-binaries`) is not used: it is UPX-packed and, unpacked, a
dynamically linked glibc program, which the runner image of the nodes cannot run, and there is
none for arm64.

| | |
|---|---|
| Upstream commit | `c4a09096ab401b57f52e092c8f2f829c8fac7628` (2026-10-05) |
| Source archive | `https://codeload.github.com/Psiphon-Labs/psiphon-tunnel-core/tar.gz/<commit>`, SHA-256 `35522b4b5e8b39acfaad6fcc5a98b5164cea9eb8ae5a6e5c691270b87f42dd0f` |
| Toolchain | `go1.26.8`, the toolchain of its go.mod (its psiphon-tls needs that Go exactly) |
| Build | `./ConsoleClient`, `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-mod=vendor` after `go mod verify`, `-ldflags "-s -w -buildid=` and the build information of upstream's make.bash`"` |
| Version in Postern | `20261005-c4a09096ab` |
| SHA-256, linux/amd64 | `c1767915e1773bd812b64238377de262b135d9aafe097b24e09190ff6e4b0b33` |
| SHA-256, linux/arm64 | `eadefe0c157bd6645420e5d63b124e50de223a76206eda788165505555f6b1f8` |

The build is reproducible: the panel pins those SHA-256s (`internal/panel/releases/builtin.json`)
and the release tool refuses a build with other bytes (`check-build`). The panel takes the
files from the release of Postern that it is, on its release source, and checks the pin, the
signature, that each is a static program that is not packed, and the node tries it out before
it runs it. The pins are in `scripts/psiphon-core.env`; a new upstream commit is a new version
with new pins. A panel that is no published release (a dev build) or cannot reach its release
source (air-gapped) takes the two files with their `.minisig` as a release upload instead, with
the same checks ([releasing.md](../releasing.md#a-private-gitea)).

## Source offer

The corresponding source of the binaries is psiphon-tunnel-core at the commit above, with its
vendored modules: <https://github.com/Psiphon-Labs/psiphon-tunnel-core/tree/c4a09096ab401b57f52e092c8f2f829c8fac7628>
(the archive above, whose SHA-256 the build checks), and the build script
`scripts/psiphon-core.sh` of the Postern release that shipped them. Whoever distributes the
binaries (a release, an image, a mirror) passes on the GPL-3.0 and that source. On request, the
maintainers of Postern, and the operator of an installation that distributes the binaries, provide
that source on the same terms, for at least three years after the last release that shipped them.

## Network

A Psiphon egress resolves names only through the node's DNS: in DNS mode `doh` (the default)
that is the DNS-over-HTTPS forwarder of the edge, so no DNS query of Psiphon leaves the node over
UDP. Psiphon's tunnel, though, is its own: among the protocols that psiphon-tunnel-core tries are
some that run over UDP to port 53 of Psiphon's servers. Those datagrams are not DNS, but a
firewall that judges by the port sees UDP/53 to an address that is no resolver. A node that drops
UDP to port 53 (`iptables -I OUTPUT ! -o lo -p udp --dport 53 -j DROP`, as production nodes do)
loses nothing: the datagrams are dropped and Psiphon falls back to another protocol at once.

## Configuration

A client without a Psiphon partner agreement uses the ids `FFFFFFFFFFFFFFFF` and the public
remote server list with its signature key, as warp-plus (`psiphon/p.go`) and Oblivion do. No
statement from Psiphon allows this use, and Psiphon may withdraw it. An operator with partner ids
sets them on the egress (propagation channel id and sponsor id). Psiphon egresses stay marked
experimental.

## Exit country

A Psiphon egress goes out of **any country** (the default for a new one: `EgressRegion` is `""`
in `psiphon.json`, and Psiphon picks the server) or of one country of the list. Psiphon does not
have servers in every country of the list at every moment: on 2026-10-28 a node found none in
`FI`, while `DE`, `NL`, `US` and `SG` had tunnels within seconds. An egress whose country has
no server never comes up, and its generations fail after the ready timeout with
`psiphon: Psiphon has no server in FI at the moment; choose another country or "any"` when the
notices of the client show it. Otherwise they fail with the usual `psiphon: no tunnel yet: ...`,
which for an egress with a country ends in `(if this lasts, Psiphon may have no reachable server
in FI: try another country or any)`. Any country is the safe choice; choose a country only when
the exit address has to be in it.

How the agent tells (`internal/providers/psiphoncore`, `noServer`): `psiphon.json` sets
`"EmitDiagnosticNotices": true`, so that the client writes its diagnostic notices too. When it
starts to establish a tunnel it writes a `CandidateServers` notice with the servers that its
datastore has for the country. On a fresh cache that is 0 for every country, "any" included, so
0 alone says nothing: the agent says "no server" only for a scan of `count` and `initialCount`
0 with a `RemoteServerListResourceDownloaded` notice (the server list came) before or after it,
and no `ConnectingServer` notice since. A node that cannot download the server list gets the
usual message with the hint, never "no server". A later `CandidateServers` notice decides anew,
and a `ConnectingServer`, `ConnectedServerRegion` or a `Tunnels` notice that counts one or more
says that there is a server. The agent reads the whole of each notices file for this (they rotate
at 1 MiB, about 18 minutes of a client with diagnostic notices), so the scan at the start of a
generation is still there at the end of its ready timeout. An
`AvailableEgressRegions` list that is not empty and lacks the country is taken as the same sign,
but the public server list carries no regions, so in practice that list stays empty.

The diagnostic notices stay on the node: they go to the notices files under the cache of the
generation, which the client rotates at 1 MiB (two files, `notices` and `notices.1`), and to the
log of the container, which is capped at two files of 5 MB. They are not sent to the panel. With
`EmitDiagnosticNetworkParameters` left off, the client redacts the network parameters (such as
the URLs of downloads) in them.

Any country needs an agent of v1.0.1 or newer (capability `egress-psiphon-any`): an agent of
v1.0.0 refuses a Psiphon egress without a country, so the panel refuses to send it one and asks
to upgrade the node; the egresses with a country go on as before.
