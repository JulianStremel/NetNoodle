# Web interface

The pages of the web interface and the Map views.

[← Back to the README](../../README.md)

## Layout

- **Sidebar** (left): the pages with their counters (open findings, devices, decisions that wait for approval), the kill switch, and the user with **Password** (change your own password; asks for the current one and logs out your other sessions) and **Log out**. Collapse it to an icon bar with the arrow button or the key `[`. The browser keeps your choice. On a narrow screen the sidebar is collapsed.
- **Search** (top, `Ctrl+K`): a CVE opens the findings with that CVE; other text opens the device list with that filter.
- **Overview**: number tiles, the riskiest devices, the decisions that wait for approval (with **Approve** and **Reject**), the risk of each network, the latest events, the state of the threat feeds, and the server keys.
- **Device page**: identifiers, reachability, tags, services, vulnerabilities, packages, and the devices on the same host.

![Overview](../img/overview.jpg)

## Map page

The **Map** page shows all devices in one view. Select a visualization at the top:

| View | What it shows |
|---|---|
| Constellation | Each network is a nebula and each device is a star. A Proxmox host and its guests look like a small solar system. A ring shows a known exploited vulnerability (KEV). |
| Radar | The riskiest devices are near the center. Each sector is a network. Guests are near their host. |
| City | Each network is a district and each device is a building. Height shows the number of packages, color shows the risk. A red beacon shows a known exploited vulnerability (KEV). |
| Flow | The path from a vulnerability to the package, the exposed service, the device, the host and the network. |
| Routing | Each network is a disk around its router (gateway). Arrows show which network can open connections to which other network: green = allowed, amber = partly allowed, red = blocked. Click a network to see its devices and its rules. |

![City view](../img/map-city.jpg)

### Devices in several networks

A device can be in more than one network. netnoodle shows each network with one of these roles:

- **now**: the device is in this network now. This is its home network.
- **now, with others**: the device is in several networks at the same time, for example a server with two network interfaces. Constellation shows it between the nebulae, with dashed lines.
- **routes it**: the device routes this network, for example the gateway. It is between all of its networks.
- **before**: the device had an address in this network earlier, but not now. For example, a laptop that used the VPN last week and is on the LAN today. Constellation shows a hollow star in that network, Radar shows a dashed blip when you select the network, City and Routing count it as "before".

An address is "now" if a source reported it less than 1 hour before the newest address of the device. Only the devices that are in a network now count for the risk of the network.

The network names, VLANs and address ranges come from a source that reports networks (UniFi). Without such a source, netnoodle makes a /24 (IPv4) or /64 (IPv6) network from each address.

Click a device to see its blast radius: its host, its guests and the other guests of the same host. A compromise of one of them can affect the others. Double-click a device to open its page.

The risk of a device (0 to 10) comes from its worst open finding: 70 % of the CVSS score, plus 2 if attackers use the vulnerability (KEV), plus 1 if the package has a network service that listens on an address other than loopback, plus the EPSS probability.
