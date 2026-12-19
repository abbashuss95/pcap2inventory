# Public ICS captures to practise on

pcap2inventory ships only its own synthetic demo capture. These public collections are useful for practice. They
belong to their authors: download them from the source, read each license or usage note, and cite the authors if
you publish results.

| Collection | What is in it | Where |
|---|---|---|
| ICS-pcap (automayt) | A large set of captures sorted by protocol: Modbus, S7, DNP3, EtherNet/IP, BACnet, IEC 104, PROFINET and more | https://github.com/automayt/ICS-pcap |
| ICS-Security-Tools (ITI) | Tools, references and a folder of protocol captures collected by the Information Trust Institute | https://github.com/ITI/ICS-Security-Tools |
| 4SICS ICS Lab captures (Netresec) | Traffic recorded in the 4SICS conference ICS lab, with several vendors' PLCs | https://www.netresec.com/?page=PCAP4SICS |
| Wireshark sample captures | Short captures for many protocols, including Modbus, DNP3, S7comm, CIP and BACnet | https://wiki.wireshark.org/SampleCaptures |

Tips:

- Many protocol samples are a few packets long, so pcap2inventory will often say *low confidence* or *Unknown*.
  That is expected: role inference needs to see devices behave over time.
- Never share captures from a real site. Even "just traffic" reveals IP plans, device models and firmware versions.
