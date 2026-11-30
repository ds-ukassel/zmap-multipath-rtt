# ZMap: The Internet Scanner (Multipath / RTT fork)

> **This is a research fork of [ZMap](https://github.com/zmap/zmap).**
> It is **not** kept in sync with upstream Zmap.
> On top of the original tool it adds four probe modules for
> **multipath scanning with per-path round-trip-time (RTT) measurement**,
> developed for the SIGCOMM 2026 paper
> *"LARS: Keeping local traffic local with Latency-Aware Route Servers at IXPs."*
> For the original, up-to-date tool, please use [zmap/zmap](https://github.com/zmap/zmap).

ZMap is a fast single packet network scanner designed for Internet-wide network
surveys. On a typical desktop computer with a gigabit Ethernet connection, ZMap
is capable of scanning the entire public IPv4 address space on a single port in
under 45 minutes. 

Multipath probe modules
-----------------------

This fork adds four probe modules that send each probe out over **multiple
egress next-hop interfaces** and recover the **per-path RTT** of every response.
They are intended to be run from an IXP (or any vantage point with several
next hops toward a destination /24) to measure, per destination
prefix, the latency of each available path — the measurement substrate used by
the LARS route server.

| Module (`-M`)                  | L4   | Port arg | Source files                                              |
| ------------------------------ | ---- | -------- | --------------------------------------------------------- |
| `icmp_echoscan_sweeproutes`    | ICMP | no       | `src/probe_modules/module_icmp_echoscan_sweeproutes.c`    |
| `tcp_synscan_multipath_rtt`    | TCP  | yes      | `src/probe_modules/module_tcp_synscan_multipath_rtt.c`    |
| `tcp_ackscan_multipath_rtt`    | TCP  | yes      | `src/probe_modules/module_tcp_ackscan_multipath_rtt.c`    |
| `udp_multipath_rtt`            | UDP  | yes      | `src/probe_modules/module_udp_multipath_rtt.c`            |

All four modules share the same input convention:

* They take **no target port** for ICMP, and a **destination port** (`-p`) for
  the TCP and UDP modules.
* They all accept a **route table** via `--probe-args=<path-to-csv>`.
* For every destination address they look the corresponding `/24` up in the
  route table, then emit one probe **per egress MAC** listed for that prefix,
  varying the Ethernet destination address and encoding the send timestamp
  (and, for TCP/UDP, the egress index) into header fields so the response can be
  tied back to the path it took.
* Each module emits an `rtt_us` field (round-trip time in microseconds), an
  `eth_sent_payload_dst` field (the egress MAC the probe was sent to), plus the
  usual classification/success fields.

### Route table format

`--probe-args` points to a CSV file with one line per destination `/24`. The
first column is the prefix written as `a.b.c` **without the trailing octet or
dot** (i.e. the /24 of the scanned targets with the last octet removed), and
every subsequent column is a next-hop Ethernet (MAC) address to send probes out
of:

```
10.0.0,00:11:22:33:44:55,00:11:22:33:44:66
10.0.1,00:11:22:33:44:55,00:11:22:33:44:77,00:11:22:33:44:88
198.51.100,00:aa:bb:cc:dd:ee
```

Each target IP in `10.0.0.0/24` will be probed once per MAC listed for `10.0.0`.
The TCP and UDP modules encode the egress index into a few header bits and
truncate longer lists to **15 MACs** per prefix (with a warning); the ICMP
module stores the egress MAC in the probe payload and has no such small limit.

### Example: ICMP multipath route sweep

The following scans `10.0.0.0/24` sending one ICMP echo request per egress next
hop listed in `routes.csv`, and writes the per-path RTT of each reply to
`results.csv`:

```sh
sudo zmap -M icmp_echoscan_sweeproutes \
    --probe-args=routes.csv \
    -i eth0 -r 10000 \
    -O csv -f saddr,dst_raw,rtt_us,eth_sent_payload_dst,classification,success \
    -o results.csv \
    10.0.0.0/24
```

Example `routes.csv` for the target above:

```
10.0.0,00:11:22:33:44:55,00:11:22:33:44:66
```

The TCP SYN / ACK and UDP modules are invoked the same way, additionally passing
a destination port with `-p <port>`. List the available probe modules and their
fields with `zmap --list-probe-modules` and `-M <module> --list-output-fields`.

### Interpreting the output

* Only rows with `success=1` carry a decoded RTT and egress MAC.
* ICMP module: RTT and `eth_sent_payload_dst` come from the probe payload, which
  only echo replies carry. ICMP errors (`unreach`, `timxceed`, ...) and echo
  replies whose payload was truncated (`echoreply-truncated`) have empty
  `rtt_us`, `sent_timestamp_*`, `dst_raw` and `eth_sent_payload_dst`.
* TCP/UDP modules: responses whose encoded fields do not decode (bad parity or
  unknown MAC index) are classified `tcp-tampered` / `icmp-tampered` /
  `udp-tampered` and have empty timing fields.
* The TCP and UDP modules encode only 6 (TCP) or 7 (UDP) bits of the send
  second, so RTTs are valid up to 64 s and 128 s respectively.

### Testing the multipath modules

`test/multipath_lab/multipath_lab.sh` builds a small virtual network (a scanner,
two routers adding 5 ms and 25 ms of delay, and a target) inside an
unprivileged user/network namespace, runs all four modules against it and
checks the per-path RTTs and classifications, including ICMP-error responses,
truncated echo replies and the seconds-counter wrap. No root privileges are
needed and the host network is not touched. Requirements: `iproute2` (`ip`,
`tc` with netem), `nft`, `socat`, `python3` and unprivileged user namespaces.

```sh
test/multipath_lab/multipath_lab.sh ./src/zmap
```

It takes up to about 2.5 minutes, because the seconds-wrap test waits for a
specific second; set `MPLAB_SKIP_WRAP=1` to skip it. Every check prints
`PASS`/`FAIL`, and the exit status is non-zero if any check fails.

Installation
------------

**Instructions on building ZMap from source** can be found in [INSTALL](INSTALL.md).
In short, install the dependencies listed there (CMake, GMP, gengetopt, libpcap,
flex, byacc, json-c, libunistring, libjudy, pkg-config — plus libdnet on macOS),
then:

```sh
cmake .
make -j4
sudo make install
```

Citation
--------

If you use this fork's multipath modules for published research, please cite the
LARS paper:

```
@inproceedings{lars2026,
  title     = {{LARS}: Keeping local traffic local with Latency-Aware Route Servers at {IXPs}},
  author    = {de Andres Hernandez, David and Alhamwy, Yasin and Wagner, Daniel and
               Stephan, Maximilian and Wichtlhuber, Matthias and Hohlfeld, Oliver},
  booktitle = {Proceedings of the ACM SIGCOMM Conference},
  year      = {2026}
}
```

Please also cite the original ZMap research paper on which this fork is based:

```
@inproceedings{durumeric2013zmap,
  title={{ZMap}: Fast Internet-wide scanning and its security applications},
  author={Durumeric, Zakir and Wustrow, Eric and Halderman, J Alex},
  booktitle={22nd USENIX Security Symposium},
  year={2013}
}
```

License and Copyright
---------------------

ZMap Copyright 2013 Regents of the University of Michigan.

The multipath / RTT probe modules (`module_icmp_echoscan_sweeproutes`,
`module_tcp_synscan_multipath_rtt`, `module_tcp_ackscan_multipath_rtt`, and
`module_udp_multipath_rtt`) are Copyright 2023 DE-CIX Management GmbH.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use
this file except in compliance with the License. You may obtain a copy of the
License at http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed
under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied. See [LICENSE](LICENSE) for the
specific language governing permissions and limitations under the License.
