# Insights

Insights is a web UI for Linux hosts. Hosts are grouped into environments (a Nutanix cluster, an OpenStack cluster, or any other set). Each host runs an agent that samples every minute and pushes to the server every 30 minutes. The server is two podman containers: the web UI and TimescaleDB.

## This server

Open [http://10.69.2.167:8080](http://10.69.2.167:8080).

Admin token:

```
45bc4f0bd5e68d3d92896936d6e839c0
```

Click **Admin**, paste the token, and this browser can add environments, add extra details, and remove hosts. The same value is `ADMIN_TOKEN` in `deploy/secrets.env` on the server (`/home/sergei/insights/deploy/secrets.env` and `/etc/insights/secrets.env`).

This directory and the checkout at `~/insights` on `10.69.2.167` are the same tree. The running web image was built from it, and the agent in both is **0.2.4**. `deploy/secrets.env` is only on the server. A host keeps the agent from its last install until you add it again.

| Environment | Host | Address | Agent on the host |
| --- | --- | --- | --- |
| EE10 | EE10-HOST-B | 10.69.0.102 | 0.2.2 |
| EE10 | EE10-HOST-C | 10.69.0.103 | 0.2.2 |
| EE10 | EE10-HOST-D | 10.69.0.104 | 0.1.0 |
| EE1 | NTNX-17SM6F212216-A | 10.69.0.11 | 0.2.2 |
| EE1 | NTNX-17SM6F212216-B | 10.69.0.12 | 0.2.2 |
| EE1 | NTNX-17SM6F212216-C | 10.69.0.13 | 0.2.2 |
| EE1 | NTNX-17SM6F212216-D | 10.69.0.14 | 0.2.2 |

0.2.2 already sends bonding, LLDP, and `smartctl`. 0.2.4 also reads a Marvell boot riser (`mvcli` or `mnv_cli`) and, when `smartctl` cannot read an NVMe disk, `nvme smart-log` and `nvme error-log`. None of the hosts are on 0.2.4 yet, so Boot disks is empty. EE10-HOST-D is still on 0.1.0, so it also has no Bonding, LLDP, or SMART page. **NTNX-17SM6F212216-D** `sda` has an open alert: grown bad blocks (`Later_Bad_Block`) are 38.

## Deploy the server

The target is a fresh Rocky Linux, CentOS, or RHEL machine with working `dnf` or `yum` repos and a route to the internet (the installer pulls a TimescaleDB image and builds the web image).

From the machine you are sitting on, with this directory checked out:

```bash
bash deploy/deploy-server.sh user@HOST
```

That copies the tree to `~/insights` on HOST and runs the installer. You need SSH to HOST and passwordless sudo there.

Or, on the target itself, after the directory is there:

```bash
sudo bash deploy/install-server.sh
```

The installer installs podman, opens TCP 8080 in firewalld when firewalld is running, starts the database and the web service, and prints the URL and the admin token. Tokens are written to `deploy/secrets.env` in the checkout and to `/etc/insights/secrets.env`. Running it again keeps the same tokens and the same database; the containers restart.

The UI is `http://<that machine>:8080`.

## Deploy an agent

From the UI, unlock Admin and click **Add hosts**, next to **Add environment**. Enter the environment, the SSH user, the SSH password, and one host per line. A line can name its own user (`nutanix@10.69.1.104`); the other lines use the user in the form. The server then does the same install as the command below. The password is used for that SSH session and is not saved.

You can still run the installer from a machine that can SSH to the host. If your key is not on that host, the script asks for the password of the user in the command (`root@10.69.0.102` asks for root). It asks once and reuses that connection. The script reads the ingest token from `deploy/secrets.env`. If that file is not in the checkout, it copies it from the Insights server with an SSH key and does not ask for a password for that copy.

```bash
bash deploy/deploy-agent.sh root@10.69.0.102 EE10 \
  --kind nutanix \
  --description "Nutanix AHV cluster EE10" \
  --url http://10.69.2.167:8080
```

`root@` can be omitted; `10.69.0.102` means `root@10.69.0.102`. If you SSH as a normal user, that user needs passwordless sudo.

`--kind` is `nutanix`, `openstack`, `linux`, or `other`. It defaults to `linux`.

The script copies the agent, writes `/etc/insights-agent/config.json`, enables `insights-agent`, and pushes once. The host shows up under that environment name. If the environment does not exist yet, the push creates it.

### What the host needs

- Linux with systemd
- Python 3.6 or newer, already installed. The installer does not install packages. If Python or systemd is missing, it stops and prints the command to run yourself (`sudo dnf install python3` on Rocky, CentOS, or RHEL)
- SSH as root, or as a user with passwordless sudo. From the UI, type that user's password. From the command line, a key is used when it is accepted; otherwise the script asks for that user's password
- Root can write `/usr/local/bin`, `/etc`, and `/var/lib`

`virsh`, `dmidecode`, `ethtool`, `smartctl`, `ipmitool`, `nvme`, `mvcli`, and `mnv_cli` are optional. Without them the host still reports CPU, memory, load, disks, and NICs. VM names and firmware stay empty. A Marvell SATA boot riser needs `mvcli`. A Marvell NVMe boot riser needs `mnv_cli`.

### Ports

The host opens a connection to the Insights server to push metrics. The server pings each host, and it opens SSH only while **Add hosts** is installing an agent.

| Direction | Port | When |
| --- | --- | --- |
| Host → Insights server (`10.69.2.167`) | TCP 8080 | Always. HTTP push every 30 minutes, and once when the agent starts |
| Insights server → host | ICMP | A ping every 10 minutes |
| Insights server → host | TCP 22 | Only while **Add hosts** is installing the agent |
| Workstation → host | TCP 22 | Only while `deploy-agent.sh` is installing the agent |

The database is not published. Agents do not use UDP. On the server, `deploy/install-server.sh` opens TCP 8080 in firewalld when firewalld is running.

A later install of the same host with a different environment name moves it to that environment.

On the monitored host:

```bash
insights-agent push          # send what has been collected, right now
systemctl status insights-agent
journalctl -u insights-agent -n 50
```

The agent is Python 3.6 or newer, standard library only. The installer copies the agent and enables the service. It does not install packages on the host. Each sample is appended to `/var/lib/insights-agent/spool.jsonl` and stays there until the server accepts the push. After a push those lines are not sent again. The file drops the sent prefix once it is larger than 1 MiB. If the server is unreachable, unsent samples are kept up to 720 (about 12 hours); older unsent samples are then dropped. The server keeps every accepted sample. Chunks older than 7 days are compressed. Removing the host deletes the spool.

These AHV machines have no SFTP, so the script copies files over the SSH shell. `scp` to them fails; you do not need to do that yourself.

## Add an environment

An environment is a name plus a kind. Hosts join it when their agent is installed with that name.

1. Open the UI and click **Admin**.
2. Paste `45bc4f0bd5e68d3d92896936d6e839c0`.
3. Click **Add environment**.
4. Set the name, kind, and description. The name is up to 64 characters: letters, digits, spaces, `.`, `_`, `-`, and it must start with a letter or digit.

The page is empty until a host reports. Install the agent with the same name:

```bash
bash deploy/deploy-agent.sh root@10.1.2.3 MyCluster \
  --kind openstack \
  --description "Lab OpenStack" \
  --url http://10.69.2.167:8080
```

You can skip the UI. The first push creates the environment from `--kind` and `--description`. A later push does not overwrite a kind or description you already saved. With Admin unlocked, the summary page has a form to change those two fields.

A detail whose key is `label` replaces the hostname in the left column. Other details (rack, serial, owner) are free text.

## What the UI shows

The left column is the environments. Under one:

- **Summary** — host count, addresses, distribution, kernel, CPU model, sockets, cores, threads, memory, VM count, package versions (QEMU, libvirt, Open vSwitch, and others), and charts of CPU busy and memory used for every host. The VMs number opens the VM list.
- **Alerts** — ping failures, disk faults, new IPMI events, NIC error increases, and boot-riser faults. Acknowledge changes an open alert to acknowledged. A counter that rises past the acknowledged value, or a ping that fails again after recovering, opens it again.
- **Hosts** — click it to open the machines in that environment. The list stays closed until you do. A host's Overview has its identity plus CPU, DIMMs, storage, HBAs, NICs, display adapters, power supplies, and firmware. BIOS and DIMMs come from SMBIOS, BMC firmware from IPMI, disk firmware from SMART, and NIC firmware from ethtool. A card passed through to a guest does not show its firmware here. Nutanix VDISKs are not listed. CPU holds the idle, busy, mpstat, and load-average charts. Memory holds MemAvailable and memory used. Disks hold their charts and the latest `smartctl -a -T permissive` output, collected about once an hour. When smartctl cannot read an NVMe disk, agent 0.2.4 uses `nvme smart-log` instead, and `nvme error-log` for the error count (`/dev/spdk/<disk>` when that path exists). An alert opens as soon as any of these is true: critical warning above 0 (the value is a bit field, and 1 already means spare is below the drive's own limit), available spare below its threshold, percentage used above 90%, media errors, error-log entries, an `nvme error-log` count, an endurance-group warning, or time spent over the critical temperature. On a SATADOM or other smartctl disk, an alert also opens when the raw count is already above zero for reallocated, pending, or uncorrectable sectors, end-to-end errors, spin retries, grown bad blocks (`Later_Bad_Block`), program failures, erase failures, bad clusters, or SATA PHY errors, and when the wear indicator is 10% life remaining or less. CRC errors and command timeouts alert only when the count increases. Power-loss counts, factory bad-block totals (`Total_Bad_Block_Count`), spare-remaining raw 0 while the normalized value is still 100, seek and throughput raw values, and ordinary temperature do not. Boot disks, in that same group, shows a Marvell SATA riser from `mvcli` or a Marvell NVMe riser from `mnv_cli`: RAID status, the physical members, and SMART. The same NVMe faults alert there, and a SATA member alerts on the same grown-defect attributes. A virtual disk that is not functional alerts as well. The controller event log is left unread, because displaying it can erase it. Network holds a reachability chart (the server pings the host every 10 minutes), a Bonding page from `ovs-appctl bond/show` (mode, LACP, fallback, and which members are active or passive; the hash list is left out), an LLDP page from `lldpctl` collected once a day, and, on each NIC, bandwidth plus the useful `ethtool -S` error counters, collected about every 30 minutes. IPMI is `ipmitool sel list`.
- **VMs** — every guest, the node it runs on, state, vCPUs, and memory. The name is the Title from `virsh list --title`. On AHV that is the human name (`sergei_os_net_01`); the libvirt name is often a UUID and is in its own column. The controller VM has no title, so it shows the libvirt name (`NTNX-EE10-HOST-B-CVM`).

A host is **live** if it pushed within 45 minutes, **late** within 3 hours, and **down** after that. A push every 30 minutes is normal. **Removed** means collection was stopped and the history was kept.

Charts stay at one-minute resolution for ranges up to 26 hours. Longer ranges are averaged. The one-minute rows stay in the database until you remove that host completely. Chunks older than 7 days are compressed.

**CPU.** `%idle` is the idle field from `/proc/stat`, the same number `mpstat` prints. `%busy` is `100 − %idle`: user, system, iowait, interrupts, steal, and guest. On these hypervisors a large part of busy time is `%guest`. The CPU page draws idle and busy on a 0–100 scale, then the breakdown.

**Network.** Only physical uplinks and bonds (`eth0`–`eth3` on EE10). Open vSwitch bridges are not collected.

**Disks.** Latency is the average service time of the I/O that completed that minute. A minute with no reads has a blank read-latency point.

To force a push from a host: `ssh root@HOST insights-agent push`.

### Remove a host

Open a host and click **Remove host** on the right of its name. If this browser is not unlocked, it asks for the admin token first. Both choices stop collection, and the agent uninstalls itself on the next push (within 30 minutes, or straight away if you run `insights-agent push`): the service, `/usr/local/bin/insights-agent`, `/etc/insights-agent/`, and `/var/lib/insights-agent/`.

- **Preserve the data.** The host stays in the list with status **removed**. Charts, inventory, and details remain. New samples are refused.
- **Remove completely.** The host leaves the list, and its charts, inventory, and details are deleted.

On a preserved host, **Add again** asks for the SSH user and password, installs the agent, and new samples continue on that same page. `deploy-agent.sh`, or **Add hosts** with the same environment, does the same when the machine's hostname still matches. A completely removed host comes back as a new host.

## Files

On the Insights server:

| Path | What it is |
| --- | --- |
| `~/insights` | this tree |
| `~/insights/deploy/secrets.env` | admin token, ingest token, database password |
| `/etc/insights/secrets.env` | the copy systemd reads |
| `insights-db.service`, `insights-app.service` | the two containers |

```bash
sudo systemctl status insights-db insights-app
sudo journalctl -u insights-app -n 80
curl -sf http://127.0.0.1:8080/api/v1/health
```

On a monitored host:

| Path | What it is |
| --- | --- |
| `/usr/local/bin/insights-agent` | the agent |
| `/etc/insights-agent/config.json` | server URL, token, environment name |
| `/etc/systemd/system/insights-agent.service` | the service |
| `/var/lib/insights-agent/` | unsent samples |

Removing the host in the UI stops collection and, on the next push, deletes these files. Preserve the data keeps the history in Insights. Remove completely deletes that too.
