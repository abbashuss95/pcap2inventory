# How to get a capture safely

pcap2inventory needs a capture file (`.pcap` or `.pcapng`) of traffic from the OT network. Getting one is easy, but
on a live plant it must be done carefully and with permission.

> [!WARNING]
> Only capture on networks you are authorised to work on, with the site owner's written approval.
> A capture contains IP plans, device models, firmware and sometimes passwords: treat it as confidential, store it
> encrypted, and never upload it to public sites or share it outside the project.

## 1. Pick where to listen

| Option | How | Good for |
|---|---|---|
| **SPAN / mirror port** (best) | Ask the network owner to copy the traffic of the OT switch, or of the uplink between levels, to a free port, and plug a laptop into it | Seeing many devices without touching them |
| **Network TAP** | A small passive device placed in a cable | Critical links where switch changes are not allowed |
| **Existing sensor** | Dragos, Nozomi, Claroty and similar sensors can often export a pcap for a time window | Sites that already have OT monitoring |
| **Lab or simulator** | Your own lab, OpenPLC, or a training rig | Learning and testing |

Mirror the **uplinks between levels** (for example between the control network and the supervisory network) to see
the conduits. Mirror an **access switch** to see the devices behind it.

## 2. Record

**Wireshark (Windows, macOS, Linux):** choose the interface plugged into the mirror port, press start, and later
*File > Save As* `.pcapng`. Wireshark only listens: it does not send traffic to the plant.

**tcpdump (Linux, macOS):**

```bash
# record in 100 MB files until you press Ctrl+C
sudo tcpdump -i eth1 -s 0 -C 100 -w site-capture.pcap
```

Make sure the laptop does not talk on the OT network itself: disable Wi-Fi bridging, DHCP and other services on the
capture interface, or give it no IP address at all.

## 3. How long?

| Length | What you will see |
|---|---|
| 10 minutes | Cyclic polling: HMIs and controllers, most of the main devices |
| One shift (8-12 hours) | Backups, historian collection, operator actions, scheduled jobs |
| Including maintenance or start-up | Engineering workstations, program downloads, remote access sessions |

Devices that stay silent during the capture are not found. Longer captures find more.

## 4. Analyse

```bash
pcap2inventory site-capture.pcapng -o site-report
```

Several files from the same site can be analysed together:

```bash
pcap2inventory capture-*.pcap -o site-report
```

Capture again later and compare, to spot new devices and new connections:

```bash
pcap2inventory next-month.pcapng -o site-report-2 --baseline site-report
```
